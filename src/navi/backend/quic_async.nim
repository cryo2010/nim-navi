## Async, multiplexed HTTP/3 driver for the asyncdispatch backend. A
## `QuicConnAsync` carries many concurrent streams over one QUIC connection: a
## single background reader drives the connection's I/O (send / recv / QUIC timer)
## and completes each stream's future as it finishes, while `requestOnConn` and the
## streaming API submit streams and await them. Imports quic for the FFI and the
## {.compile.}/link pragmas. -d:naviHttp3-only.
##
## Only the fd-readiness core (wake / step / reader / waitProgress / openConnAsync)
## is written here; the request/stream/tunnel bookkeeping is the shared
## `quic_common.nim`, `include`d at the end. See that file for the split.
when not defined(naviHttp3):
  {.error: "navi/backend/quic_async is a -d:naviHttp3-only module.".}

import std/[asyncdispatch, monotimes, nativesockets, os, sets, strutils, tables]
from std/times import inMilliseconds
import ../core/response   # ResponseTooLargeError, used by the shared quic_common fragment
import ../core/cancel     # Request.abort
from ../core/headers import wireCap
import ./quic, ./lifetime, ./timing, ./resolve_async
from ./asyncdispatch import withinMs
export quic

proc sockSend(fd: cint, buf: pointer, len: csize_t, flags: cint): int
  {.importc: "send", header: "<sys/socket.h>".}
proc sockRecv(fd: cint, buf: pointer, len: csize_t, flags: cint): int
  {.importc: "recv", header: "<sys/socket.h>".}

let invalidFd = osInvalidSocket.AsyncFD

template rawFd(fd: AsyncFD): cint = fd.int.cint

type
  QuicConnAsync* = ref object
    ## One multiplexed HTTP/3 connection to an origin. Reused across requests.
    c: pointer                        ## H3Conn* (nil once closed)
    fd: AsyncFD                       ## registered with the dispatcher, or invalid
    waiters: Table[int64, Future[void]]  ## buffered request: stream id -> done future
    recvReady: Table[int64, Future[void]] ## streaming: stream id -> "progress" future,
                                          ## woken each reader cycle so a parked
                                          ## headers/body pull re-checks the C buffers
    wakeup: Future[void]              ## the reader's current wait, wake() to poke it
    flushPending: bool                ## set by the shared quic_common when a body read
                                      ## queued stream credit; only chronos acts on it
                                      ## (this backend must never poke -- see below)
    scratch: string                   ## reusable body-read buffer (see quic_common)
    sendKey: int64                    ## see `tunnelSend`
    control: ControlBacklog
    alive*: bool
    clientClosed: bool                ## closed because its client was (see `closeConn`)
    abandoned: bool                   ## another address won: end this handshake
    readerDone: Future[void]
    unread: HashSet[int64]            ## streams whose response is still wanted
    leftover: H3Leftover              ## `c` again, once only `unread` keeps it
    limits: Table[int64, H3ReadLimit] ## the streams with a `timeouts.read`
    heardAt: MonoTime                 ## when the last datagram came
    silent: bool                      ## not even an acknowledgement came in time
    retiring: bool                    ## see `retire`
    idleSince: MonoTime               ## since when nobody has used it (see `idleMs`)
  QuicConn = QuicConnAsync            ## the name the shared quic_common fragment uses

include ./quic_end

proc wake(qc: QuicConn) =
  ## Poke the reader so it sends a just-submitted request without waiting for its
  ## timer. A lost poke (reader momentarily not waiting) is bounded by the capped
  ## wait below.
  qc.flushPending = false             # whatever was queued goes out on the next cycle
  if qc.wakeup != nil and not qc.wakeup.finished: qc.wakeup.complete()

proc step(qc: QuicConn) {.async.} =
  ## One I/O cycle: drain outgoing datagrams, wait for readability / the QUIC
  ## timer / a wake, then feed incoming datagrams and run any due loss recovery.
  var buf: array[1500, uint8]
  var n = navi_h3_send(qc.c, addr buf[0], csize_t(buf.len))
  while n > 0:
    if sockSend(rawFd(qc.fd), addr buf[0], csize_t(n), 0) < 0:
      h3CheckSocket(qc.c, osLastError())
    n = navi_h3_send(qc.c, addr buf[0], csize_t(buf.len))
  if n < 0:
    raise newException(QuicError, h3Reason("navi HTTP/3: send failed"))
  qc.wakeSenders()

  # Cap the wait so a lost wake costs at most ~100 ms even on an idle connection.
  # That cap is also what bounds this timer's retention, so this one stays a plain
  # `await` on the signal with a fire-and-forget fallback timer rather than moving to
  # `withinMs` (issue #468): a spent entry here lives 100 ms, never a configured
  # timeout, and routing the hottest wait in the h3 pump through a second future
  # would add an event-loop hop to every I/O cycle.
  # Use sleepAsync (a heap timer) rather than addTimer, which would leak a timerfd
  # per iteration. The fd-readable callback is registered ONCE (openConnAsync), not
  # here: a per-step addRead leaks, since asyncdispatch only removes a read callback
  # when it fires. A wait that ends via the timer or a wake (the streaming pull wakes
  # on every park) leaves the callback registered forever, so a busy streaming read
  # accumulates them until the process is OOM-killed.
  let to = min(int(navi_h3_timeout_ms(qc.c)), 100)
  let signal = newFuture[void]("navi.h3.wait")
  qc.wakeup = signal
  sleepAsync(to).addCallback(proc() =
    (if not signal.finished: signal.complete()))
  await signal
  qc.wakeup = nil

  for _ in 1 .. navi_h3_max_datagrams():        # drain incoming datagrams
    let r = sockRecv(rawFd(qc.fd), addr buf[0], csize_t(buf.len), 0)
    if r < 0: h3CheckSocket(qc.c, osLastError())
    if r <= 0: break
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

proc stopIo(qc: QuicConn) =
  ## No datagram goes in or out any more. Idempotent.
  if qc.fd != invalidFd: unregister(qc.fd)
  qc.fd = invalidFd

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
      await step(qc)
      qc.checkReads()
      for sid, fut in qc.waiters:                 # buffered: wake on stream done
        if not fut.finished and navi_h3_stream_done(qc.c, sid) != 0:
          fut.complete()
      for sid, fut in qc.recvReady:               # streaming: wake parked pulls to
        if not fut.finished: fut.complete()        # re-check headers/body each cycle
  except CatchableError:
    discard
  qc.alive = false
  qc.finishWaiters()
  qc.stopIo()
  qc.ended()

proc waitProgress(qc: QuicConn, sid: int64) {.async.} =
  ## Park until the reader makes a cycle (headers/body may have advanced). We must
  ## NOT poke the reader here: wake() completes the reader's wait synchronously, so
  ## asyncdispatch runs the continuation without returning to poll(). The per-cycle
  ## sleepAsync fallback timers then never fire (poll is starved) and pile up
  ## unbounded -- a busy streaming read OOMs in seconds. The reader is instead paced
  ## by real I/O: the fd-readable callback wakes it when body data lands, and its own
  ## 100ms fallback bounds an idle wait.
  ##
  ## chronos does not poke on every park either. It used to, on the theory that its
  ## `one()` cancelled the loser timer -- it does not (`one`'s docstring: the other
  ## futures WILL NOT be cancelled), so that backend spun the same self-sustaining
  ## pump and floated its heap up over a soak. It now pokes only when a stream has
  ## frames waiting, which is the pacing this comment describes.
  let f = newFuture[void]("navi.h3.recv")
  qc.recvReady[sid] = f
  defer: qc.recvReady.del(sid)    # runs on cancellation/exception too, not just success
  await f

type
  Attempt = object
    qc: QuicConn
    done: Future[ref CatchableError]  ## nil once `qc` is verified; why it was refused,
                                      ## or a failed future, if it was not
  Race = ref object
    changed: Future[void]             ## completed when an attempt ends or the next is due

proc poker(race: Race): proc() {.closure, gcsafe.} =
  ## A callback that wakes the race. Made here, so that it holds only `race`: a closure
  ## made in the opener would hold the opener's frame, which holds the closure.
  result = proc() =
    if race.changed != nil and not race.changed.finished: race.changed.complete()

proc closer(race: Race): AbortProc =
  ## Wakes the race when the client is closed: it then starts nothing more, and ends the
  ## attempts in flight.
  let poke = race.poker
  result = proc() {.gcsafe, raises: [].} =
    {.cast(raises: []).}: poke()

proc handshake(qc: QuicConn, dial: H3Dial, c: pointer, name: string,
               tls: TlsConfig): Future[ref CatchableError] {.async.} =
  ## Drive `c`, the connection of one attempt, until its peer is verified. On failure
  ## everything the attempt held is released.
  qc.c = c
  qc.alive = true
  var verified = false
  try:
    let fd = navi_h3_fd(c).int.AsyncFD
    register(fd)
    qc.fd = fd
    # Persistent readable callback (matches chronos's addReader2): completes the
    # reader's current wait when the socket is readable. Returns false to stay
    # registered across cycles; dropped by unregister(fd) at teardown. Registering
    # this per step() instead would leak callbacks and OOM a busy streaming read.
    addRead(qc.fd, proc(a: AsyncFD): bool =
      (if qc.wakeup != nil and not qc.wakeup.finished: qc.wakeup.complete()); false)
    while navi_h3_handshake_done(c) == 0:
      # The driver gave ngtcp2 the same deadline (settings.handshake_timeout), so a
      # black-holed UDP path fails inside connectMs instead of waiting out the 30s
      # idle timer (#432); this is the belt to that braces.
      if dial.expired: raise dial.timeoutError()
      if not qc.alive:
        raise newException(QuicError,
          "navi HTTP/3: the peer closed the connection during the handshake")
      await step(qc)
      if qc.abandoned: raise newException(QuicError, "navi HTTP/3: attempt abandoned")
    result = h3Refusal(c, name, tls)  # before the connection can carry a request (#419)
    verified = result.isNil
  finally:
    if not verified: qc.release()

proc abandon(a: Attempt) {.async.} =
  ## End an attempt that lost, whatever state it is in, and wait until it is gone.
  a.qc.abandoned = true
  wake(a.qc)                          # no cancellation here: let its loop see the flag
  yield a.done
  a.qc.release()                      # it may have finished too, just later

proc openConn(dial: H3Dial, host: string, port: int, sni: string, tls: TlsConfig,
              authority: string): Future[QuicConnAsync] {.async.} =
  ## Race the addresses of `dial`, or those of `host` unless that is "".
  var live: seq[Attempt]
  var winner: QuicConn
  let race = Race()
  let hook = onClose(tls.contextStore, race.closer)
  try:
    if host.len > 0:
      requireOpen(tls.contextStore)
      let gaveUp = newFuture[void]("navi.h3.lookUp")
      race.changed = gaveUp           # so that closing the client ends it
      let looking = lookUpAsync(host, gaveUp)
      discard await looking.withinMs(dial.lookUpMs)
      if not gaveUp.finished: gaveUp.complete()
      dial.resolved(host, await looking)
    while winner == nil:
      let c = dial.startNext(live.len, port, sni, authority, tls)
      if c != nil:
        let qc = QuicConnAsync(fd: invalidFd, waiters: initTable[int64, Future[void]](),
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
        if not a.done.failed:
          let refusal = a.done.read
          if refusal.isNil: winner = a.qc
          else: dial.failed(refusal)
        elif a.done.error of CatchableError:
          dial.failed((ref CatchableError)(a.done.error))
        else: raise a.done.error
      if winner != nil: break
      if live.len == 0:
        if dial.canStart: continue
        dial.giveUp()
      race.changed = newFuture[void]("navi.h3.race")
      if dial.canStart: sleepAsync(dial.waitMs).addCallback(race.poker)
      await race.changed              # the attempts end themselves at the deadline
  finally:
    for a in live: await a.abandon()
    forget(tls.contextStore, hook)
  if tls.contextStore.isClosed:       # while the others were ending: too late to use
    winner.release()
    raise closedError()
  asyncCheck reader(winner)
  return winner

proc openConnAcrossAsync*(ips: seq[string], port: int, sni: string, tls: TlsConfig,
                          connectMs = 0, totalMs = 0,
                          authority = ""): Future[QuicConnAsync] =
  ## `openConnAsync` to a host already resolved to the numeric addresses `ips`.
  ## Exported for the interop tests; navi reaches it through `openConnAsync`.
  openConn(initH3Dial(ips, connectMs, totalMs, tls), "", port, sni, tls, authority)

proc openConnAsync*(host: string, port: int, sni: string, tls: TlsConfig,
                    connectMs = 0, totalMs = 0,
                    authority = ""): Future[QuicConnAsync] =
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
  openConn(initH3Dial(@[], connectMs, totalMs, tls), host, port,
           (if sni.len > 0: sni else: host), tls, authority)

include ./quic_common
