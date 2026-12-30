## Async, multiplexed HTTP/3 driver for the chronos backend -- the chronos twin of
## quic_async.nim. A `QuicConnChronos` carries many concurrent streams over one
## QUIC connection: a single background reader (asyncSpawn) drives the connection's
## I/O (send / recv / QUIC timer) and completes each stream's future, while
## requestOnConn / the streaming API submit streams and await them. Imports quic
## for the FFI and the {.compile.}/link pragmas. -d:naviHttp3-only.
##
## The QUIC transport, nghttp3 session, TLS and the UDP socket all live in the C
## driver (h3client.cpp, shared with the async backend); this file only pumps
## datagrams and drives the timer from chronos's event loop, waiting on the raw fd
## via chronos's low-level fd readiness (register2/addReader2) rather than a
## StreamTransport (which is TCP-only). Only that fd-readiness core lives here; the
## request/stream/tunnel bookkeeping is the shared `quic_common.nim`, `include`d at
## the end.
when not defined(naviHttp3):
  {.error: "navi/backend/quic_chronos is a -d:naviHttp3-only module.".}

import std/[monotimes, os, sets, strutils, tables]
from std/times import inMilliseconds
import pkg/chronos
import ../core/response   # ResponseTooLargeError, used by the shared quic_common fragment
import ../core/cancel     # Request.abort
from ../core/headers import wireCap
import ./quic, ./lifetime, ./timing, ./chronos_timers, ./resolve_chronos
export quic

proc sockSend(fd: cint, buf: pointer, len: csize_t, flags: cint): int
  {.importc: "send", header: "<sys/socket.h>".}
proc sockRecv(fd: cint, buf: pointer, len: csize_t, flags: cint): int
  {.importc: "recv", header: "<sys/socket.h>".}

const wakeCapMs = 100
  ## Cap on one wait, so a lost poke costs at most this even on an idle connection.

type
  QuicConnChronos* = ref object
    ## One multiplexed HTTP/3 connection to an origin. Reused across requests.
    c: pointer                        ## H3Conn* (nil once closed)
    fd: AsyncFD
    waiters: Table[int64, Future[void]]   ## buffered request: id -> done future
    recvReady: Table[int64, Future[void]] ## streaming: id -> progress future, completed
                                          ## only on a cycle that moved bytes
    wakeup: Future[void]              ## the reader's current wait; the fd-readable
                                      ## callback (or wake()) completes it
    timer: Future[void]               ## the connection's ONE fallback sleep, re-armed
                                      ## only once it fired or would fire too late
    timerAt: Moment                   ## when `timer` fires
    flushPending: bool                ## a consumer queued frames (stream-window credit
                                      ## from a body read): the next park pokes the reader
    scratch: string                   ## reusable body-read buffer (see quic_common)
    sendKey: int64                    ## see `tunnelSend`
    control: ControlBacklog
    alive*: bool
    clientClosed: bool                ## closed because its client was (see `closeConn`)
    readerDone: Future[void]
    unread: HashSet[int64]            ## streams whose response is still wanted
    leftover: H3Leftover              ## `c` again, once only `unread` keeps it
    limits: Table[int64, H3ReadLimit] ## the streams with a `timeouts.read`
    heardAt: MonoTime                 ## when the last datagram came
    silent: bool                      ## not even an acknowledgement came in time
    retiring: bool                    ## see `retire`
    idleSince: MonoTime               ## since when nobody has used it (see `idleMs`)
  QuicConn = QuicConnChronos          ## the name the shared quic_common fragment uses

include ./quic_end

proc wake(qc: QuicConn) =
  ## Poke the reader so it flushes just-submitted or just-credited frames without
  ## waiting its timer. A lost poke is bounded by the capped wait below.
  qc.flushPending = false             # whatever was queued goes out on the next cycle
  if qc.wakeup != nil and not qc.wakeup.finished: qc.wakeup.complete()

proc onReadable(arg: pointer) {.gcsafe, raises: [].} =
  ## Persistent fd-readable callback (registered once via addReader2). chronos is
  ## level-triggered, so it re-fires while the socket is readable -- no lost wake.
  let qc = cast[QuicConn](arg)
  if qc.wakeup != nil and not qc.wakeup.finished: qc.wakeup.complete()

proc armTimer(qc: QuicConn) =
  ## Make sure a fallback sleep is pending that fires no later than this cycle needs,
  ## reusing the connection's existing one whenever possible.
  ##
  ## The wait used to race a fresh `sleepAsync` per cycle through `one()`. chronos's
  ## `one()` does not cancel the loser (its docstring says so outright: the other
  ## futures WILL NOT be cancelled) and `clearTimer` only nils a timer's callback,
  ## leaving the entry in the loop's timer list until its moment -- so every cycle left
  ## a live timer, an `one()` retFuture, a future seq and two closures behind.
  let due = int(navi_h3_timeout_ms(qc.c))
  # navi_h3_timeout_ms truncates to whole milliseconds, so an expiry less than 1 ms out
  # reads as 0; floor the wait at 1 ms so a not-quite-due QUIC timer cannot spin the
  # reader at poll rate (handle_timeout below still runs the moment it is really due).
  let to = max(1, min(due, wakeCapMs))
  let at = Moment.now() + to.milliseconds
  if qc.timer != nil and not qc.timer.finished() and qc.timerAt <= at:
    return                            # the pending one fires no later than we need
  let t = sleepAsync(to.milliseconds)
  qc.timer = t
  qc.timerAt = at
  # A closure, not the raw-pointer/GC_ref pairing `onReadable` uses: it holds `qc` by
  # refcount, so a timer still pending after teardown cannot touch a freed connection.
  # A superseded timer is left to expire on its own (cancelling would not free its slot
  # any sooner, and its poke costs at worst one extra idle cycle).
  t.addCallback(proc(udata: pointer) {.gcsafe, raises: [].} =
    if qc.wakeup != nil and not qc.wakeup.finished: qc.wakeup.complete())

proc step(qc: QuicConn): Future[bool] {.async.} =
  ## One I/O cycle: drain outgoing datagrams, wait for readability / the QUIC timer
  ## / a wake, then feed incoming datagrams and run any due loss recovery. Returns
  ## whether the cycle actually moved anything (datagrams out or in, or the connection
  ## ended), which is what paces the reader below.
  var buf: array[1500, uint8]
  var moved = false
  var n = navi_h3_send(qc.c, addr buf[0], csize_t(buf.len))
  while n > 0:
    moved = true
    if sockSend(cint(qc.fd), addr buf[0], csize_t(n), 0) < 0:
      h3CheckSocket(qc.c, osLastError())
    n = navi_h3_send(qc.c, addr buf[0], csize_t(buf.len))
  if n < 0:
    raise newException(QuicError, h3Reason("navi HTTP/3: send failed"))
  qc.wakeSenders()

  # Wait for readability, the QUIC timer or a poke: one future per cycle, against the
  # connection's single re-armed timer (no `one()`, whose loser leaks -- see armTimer).
  qc.armTimer()
  let signal = newFuture[void]("navi.h3.wait")
  qc.wakeup = signal
  await signal
  qc.wakeup = nil

  for _ in 1 .. navi_h3_max_datagrams():        # drain incoming datagrams
    let r = sockRecv(cint(qc.fd), addr buf[0], csize_t(buf.len), 0)
    if r < 0: h3CheckSocket(qc.c, osLastError())
    if r <= 0: break
    moved = true
    qc.heardAt = getMonoTime()
    let rc = navi_h3_recv(qc.c, addr buf[0], csize_t(r))
    if rc < 0:
      raise newException(QuicError, h3Reason("navi HTTP/3: read_pkt failed"))
    if rc > 0:                    # peer closed gracefully: stop reading and let the reader
      qc.alive = false            # deliver completed streams, then tear down cleanly (#278)
      break
  if qc.alive and navi_h3_timeout_ms(qc.c) == 0:   # skip once a graceful close ended it (#278)
    if navi_h3_handle_timeout(qc.c) != 0:
      raise newException(QuicError, h3Reason("navi HTTP/3: handle_timeout failed"))
  return moved or not qc.alive

proc stopIo(qc: QuicConn) =
  ## No datagram goes in or out any more. Idempotent.
  if qc.fd == asyncInvalidSocket: return
  discard removeReader2(qc.fd)
  discard unregister2(qc.fd)
  qc.fd = asyncInvalidSocket
  GC_unref(qc)                      # release the ref the readable callback borrowed

proc release(qc: QuicConn) =
  ## Give up the socket and free the connection. Idempotent.
  qc.alive = false
  if qc.c != nil:
    qc.stopIo()
    qc.freeDriver()

proc reader(qc: QuicConn) {.async.} =
  ## The background reader: drive I/O and complete finished streams until the
  ## connection dies, then fail any survivors and free the connection.
  try:
    while qc.alive:
      # Only re-check the streams on a cycle that moved bytes. Completing every parked
      # pull unconditionally (as this did) is what let the pump sustain itself: a
      # consumer's park poked the reader, the reader completed all parks, every
      # consumer re-checked, found nothing new and parked again -- a loop at poll rate
      # rather than at I/O rate, whose per-cycle futures and closures are cyclic and
      # float the heap up until ORC's cycle collector (whose trigger scales with the
      # live heap) gets to them. The asyncdispatch twin is paced by real I/O; this is
      # the same pacing, arrived at from the other side.
      let moved = await step(qc)
      qc.checkReads()
      if moved:
        for sid, fut in qc.waiters:               # buffered: wake on stream done
          if not fut.finished and navi_h3_stream_done(qc.c, sid) != 0:
            fut.complete()
        for sid, fut in qc.recvReady:             # streaming: wake parked pulls
          if not fut.finished: fut.complete()
  except CatchableError:
    discard
  qc.alive = false
  qc.finishWaiters()
  qc.stopIo()
  qc.ended()

proc waitProgress(qc: QuicConn, sid: int64) {.async.} =
  ## Park until the reader's next cycle that actually moved bytes, then re-check the
  ## C-side buffers. Poke the reader only when there is something to flush -- a
  ## just-submitted stream pokes it itself, and a body read that consumed bytes
  ## returned stream-window credit that must go out (`flushPending`). Poking on every
  ## park instead made the pump self-sustaining (see `reader`) and spun the loop at
  ## poll rate, leaking a wait future, a timer and an `one()` retFuture per turn.
  let f = newFuture[void]("navi.h3.recv")
  qc.recvReady[sid] = f
  defer: qc.recvReady.del(sid)   # runs on cancellation/exception too, not just success
  if qc.flushPending: wake(qc)
  await f

type
  Attempt = object
    qc: QuicConn
    done: Future[ref CatchableError]  ## nil once `qc` is verified; why it was refused,
                                      ## or a failed future, if it was not
  Race = ref object
    changed: Future[void]             ## completed when an attempt ends or the next is due

proc poker(race: Race): CallbackFunc =
  ## A callback that wakes the race. Made here, so that it holds only `race`: a closure
  ## made in the opener would hold the opener's frame, which holds the closure.
  result = proc(udata: pointer) {.gcsafe, raises: [].} =
    if race.changed != nil and not race.changed.finished: race.changed.complete()

proc closer(race: Race): AbortProc =
  ## Wakes the race when the client is closed: it then starts nothing more, and ends the
  ## attempts in flight.
  let poke = race.poker
  result = proc() {.gcsafe, raises: [].} = poke(nil)

proc handshake(qc: QuicConn, dial: H3Dial, c: pointer, name: string,
               tls: TlsConfig): Future[ref CatchableError] {.async.} =
  ## Drive `c`, the connection of one attempt, until its peer is verified. On failure
  ## or cancellation everything the attempt held is released.
  qc.c = c
  qc.fd = AsyncFD(navi_h3_fd(c))
  qc.alive = true
  # Register the fd once; the persistent onReadable completes qc.wakeup. GC_ref keeps
  # qc alive for the raw pointer the callback borrows (dropped in `stopIo`).
  GC_ref(qc)
  var verified = false
  try:
    if register2(qc.fd).isErr or
       addReader2(qc.fd, onReadable, cast[pointer](qc)).isErr:
      raise newException(QuicError, "navi HTTP/3: fd register failed")
    while navi_h3_handshake_done(c) == 0:
      # The driver gave ngtcp2 the same deadline (settings.handshake_timeout), so a
      # black-holed UDP path fails inside connectMs instead of waiting out the 30s
      # idle timer (#432); this is the belt to that braces.
      if dial.expired: raise dial.timeoutError()
      if not qc.alive:
        raise newException(QuicError,
          "navi HTTP/3: the peer closed the connection during the handshake")
      discard await step(qc)
    result = h3Refusal(c, name, tls)  # before the connection can carry a request (#419)
    verified = result.isNil
  finally:
    if not verified: qc.release()

proc abandon(a: Attempt) {.async: (raises: []).} =
  ## End an attempt that lost, whatever state it is in, and wait until it is gone.
  await noCancel a.done.cancelAndWait()
  a.qc.release()                      # it may have finished too, just later

proc lookUp(dial: H3Dial, host: string, tls: TlsConfig) {.async.} =
  requireOpen(tls.contextStore)
  let looking = lookUpChronos(host)
  let hook = onClose(tls.contextStore, proc() = looking.cancelSoon())
  try: discard await looking.withinMs(dial.lookUpMs)
  finally:
    forget(tls.contextStore, hook)
    await noCancel looking.cancelAndWait()
  dial.resolved(host, if looking.completed: looking.value
                      else: (ips: @[], why: "the connect was given up"))

proc openConn(dial: H3Dial, host: string, port: int, sni: string, tls: TlsConfig,
              authority: string): Future[QuicConnChronos] {.async.} =
  ## Race the addresses of `dial`, or those of `host` unless that is "".
  if host.len > 0: await dial.lookUp(host, tls)
  var live: seq[Attempt]
  var winner: QuicConn
  let race = Race()
  let hook = onClose(tls.contextStore, race.closer)
  try:
    while winner == nil:
      let c = dial.startNext(live.len, port, sni, authority, tls)
      if c != nil:
        let qc = QuicConnChronos(waiters: initTable[int64, Future[void]](),
                                 recvReady: initTable[int64, Future[void]](),
                                 readerDone: newFuture[void]("navi.h3.readerDone"))
        let done = qc.handshake(dial, c, sni, tls)
        live.add Attempt(qc: qc, done: done)
        done.addCallback(race.poker)
      var i = 0
      while i < live.len and winner == nil:
        let a = live[i]
        if not a.done.finished: inc i; continue
        live.delete(i)
        if not a.done.completed: dial.failed(a.done.error)
        elif a.done.value.isNil: winner = a.qc
        else: dial.failed(a.done.value)
      if winner != nil: break
      if live.len == 0:
        if dial.canStart: continue
        dial.giveUp()
      race.changed = newFuture[void]("navi.h3.race")
      if dial.canStart: sleepAsync(dial.waitMs.milliseconds).addCallback(race.poker)
      await race.changed              # the attempts end themselves at the deadline
  finally:                            # also when cancelled
    for a in live: await a.abandon()
    forget(tls.contextStore, hook)
  if tls.contextStore.isClosed:       # while the others were ending: too late to use
    winner.release()
    raise closedError()
  asyncSpawn reader(winner)
  return winner

proc openConnAcrossChronos*(ips: seq[string], port: int, sni: string, tls: TlsConfig,
                            connectMs = 0, totalMs = 0,
                            authority = ""): Future[QuicConnChronos] =
  ## `openConnChronos` to a host already resolved to the numeric addresses `ips`.
  ## Exported for the interop tests; navi reaches it through `openConnChronos`.
  openConn(initH3Dial(ips, connectMs, totalMs, tls), "", port, sni, tls, authority)

proc openConnChronos*(host: string, port: int, sni: string, tls: TlsConfig,
                      connectMs = 0, totalMs = 0,
                      authority = ""): Future[QuicConnChronos] =
  ## Open a QUIC connection, complete the handshake, bind the h3 session, and
  ## start the background reader. `tls` is navi's full TLS policy, honoured as in
  ## `h3Open` (trust store, client credential, cipher bounds, SPKI pins and verify
  ## callback). `authority` is the origin's, as in `h3Open`.
  ##
  ## Every address of `host` is tried (quic.nim's `H3Dial`) within one budget:
  ## `connectMs`, else `totalMs`, else `h3HandshakeDefaultMs`. Raises `QuicError` on
  ## failure -- `QuicTlsError`, carrying the driver's reason, when TLS refused the
  ## connection (#446) -- `ValueError` on a pin / callback rejection, and
  ## `ClientClosedError` if the client that `tls` belongs to is closed, even meanwhile.
  ##
  ## Not an async proc: a chronos program leaks some 300 bytes for every async proc a
  ## failure is raised through (as of chronos 4.6 on Nim 2.2.10; `startNext`,
  ## `h3Refusal`). What the opener below and its callers raise still costs that much,
  ## which the Alt-Svc backoff keeps rare.
  openConn(initH3Dial(@[], connectMs, totalMs, tls), host, port,
           (if sni.len > 0: sni else: host), tls, authority)

include ./quic_common
