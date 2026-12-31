## Asynchronous transport backend: a raw non-blocking fd we own directly.
##
## This does not use std/asyncnet for TLS. asyncnet runs SSL over memory BIO
## pairs, copying every handshake flight through buffers with a fresh allocation
## and an event-loop round trip per step -- a resumed handshake costs ~1 ms of
## machinery on loopback. Instead we own the fd (asyncdispatch's async connect +
## AsyncFD), attach the SSL directly with SSL_set_fd, and drive the handshake and
## read/write via OpenSSL, awaiting fd readiness only when OpenSSL asks for it
## (WANT_READ / WANT_WRITE). That is the same lean loop as the sync backend, made
## async: the per-connection cost drops to roughly the sync backend's.

import std/[asyncdispatch, deques, nativesockets, oserrors, strutils, tables, monotimes,
            times, base64]
import ./api, ./openssl_ctx, ./happyeyeballs, ./resolver, ./resolve_async, ./tls_store, ./lifetime, ./tunnel, ./timing, ./fairness,
  ./unsent, ./readiness, ./unixpath
import ../core/response  # for navi's TimeoutError
import ../core/cancel
import ../core/socks
when defined(ssl):
  import std/openssl
when defined(posix):
  from std/posix import EINPROGRESS, EAGAIN,
    EWOULDBLOCK, EINTR, MSG_NOSIGNAL, errno
  proc cConnect(fd: SocketHandle, sa: ptr SockAddr, sl: SockLen): cint
    {.importc: "connect", header: "<sys/socket.h>".}

export api except accepts, tlsName
export asyncdispatch, tls_store
export lifetime.closeLifetime

type
  BodySink* = proc(data: string): Future[void] {.closure.}
    ## Streaming download sink for the asyncdispatch backend. Awaitable: the engine
    ## and h2 mux `await` it, so a slow sink applies cooperative backpressure (it
    ## stalls the peer via the gated receive window) rather than buffering in memory.
    ## Takes an owned `string` (navi's native body type, an 8-bit-clean byte buffer):
    ## the chunk crosses an `await` so it must be owned, not a borrowed view; being
    ## navi's own body type lets the engine move each chunk in with no copy.

  GatedBodySink* = proc(data: string): Future[bool] {.closure.}
    ## A response sink for `request()` that can stop the download early. Like
    ## `BodySink` it receives decoded body chunks of the FINAL surfaced response and
    ## is awaited (backpressure), but returns `Future[bool]`: `true` keeps the
    ## transfer going, `false` stops it cleanly (the request returns normally with
    ## `res.body == ""` and `res.bodyTruncated == true`). Only the final response's
    ## body is delivered; redirect/retry/digest/thrown-error bodies never reach it.

  AsyncBodyProducer* = proc(): Future[string] {.closure.}
    ## Pull-based upload source for the asyncdispatch backend: returns the next body
    ## chunk (or "" at end of body). The engine `await`s each call, so producing a
    ## chunk may itself await -- e.g. reading from a streaming download to pipe it
    ## into the upload in constant memory. The async analog of the sync
    ## `BodyProducer` (`core/request.nim`); its Future type is backend-specific, so
    ## it lives here rather than on `Request`, and is threaded through the send paths
    ## (mirroring `BodySink`). Not replayable: like `bodyStream`, a request carrying
    ## one is sent once and never retried/redirected/digest-replayed.

# --- bounded waits (issue #468) -----------------------------------------------
#
# std/asyncdispatch has no timer cancellation: `sleepAsync(ms)` pushes its future
# onto the global dispatcher's timer heap (`p.timers`) and nothing can take it off
# again, so until it FIRES everything that future still reaches is reachable --
# live memory, not cyclic garbage, so no `GC_fullCollect` can reclaim it. Two costs
# follow, and `withinMs` addresses both:
#
#   1. What hangs off the timer, which is `or`'s problem specifically. `complete`
#      runs a future's callbacks and then nils the list (asyncfutures' `call`), so
#      the WINNER's side unlinks itself; `or` never unlinks the LOSER's. A spent `or`
#      timer therefore kept the race it lost: timer -> its callback -> `or`'s `cb`
#      closure -> the `or` future, and on through that future's callbacks to the
#      awaiting proc's continuation and env whenever it had NOT itself completed.
#      `guard`'s `await fut or cancelFut or sleepAsync(ms)` core was navi's one such
#      race on the hot path, and it is where the 2243 bytes per request came from.
#      std/asyncdispatch's `withTimeout` does NOT have this half: as of Nim 2.2.10 it
#      clears the loser's callbacks whichever side wins, so the four `withTimeout`
#      bounds converted with it (connect, the two per-read bounds, the h2 GOAWAY
#      grace) retained only the bare entry of (2); for those, the win here is the
#      slicing, not the unlinking. `withinMs` covers both halves: it keeps the timer
#      in a local, races it explicitly, and when `fut` wins clears the timer's
#      callbacks and drops every reference its own closure env holds, so the entry
#      that outlives the wait reaches nothing but itself (see `guard`, which spells
#      out the full chain its old `or` core left behind).
#
#   2. The timer entry ITSELF, which is small but is not nothing (a `Future[void]`,
#      its heap slot, and in a non-release build the stack trace `newFuture`
#      captures: ~0.2 KB release, ~1 KB debug). One per request that lingers for the
#      full `timeouts.total` is, with (1), what made the resident heap grow with
#      rate x totalMs -- 610 MB at 12k req/s with a 60 s total (issue #468) -- so a
#      timeout longer than `naviTimerSliceMs` is armed in slices: each slice's
#      entry expires within a second and re-arms for what is left of a MonoTime
#      deadline (no drift, so the expiry lands at the same instant as before). A
#      finished request's spent slice is therefore reclaimed in at most a second
#      instead of in `totalMs`, and retention stops scaling with the timeout. This
#      is the half that applies to every bound, however it was previously written.
const
  naviTimerMaxMs = 2_000_000_000
    ## Clamp on a bound before it becomes a `Duration`: `initDuration(milliseconds
    ## = int.high)` overflows its nanosecond conversion. Also a 32-bit-safe literal
    ## (it fits a 32-bit `int`, so navi still compiles for i386/armv7, where a bound
    ## cannot exceed `int.high` = 2_147_483_647 ms anyway). About 23 days: longer
    ## than any real deadline, and the conversion stays 4 billion-fold short of the
    ## nanosecond edge.

proc withinMs*[T](fut: Future[T]; ms: int;
                  alt: Future[void] = nil): Future[bool] =
  ## Wait for `fut`, giving up after `ms` milliseconds (`ms <= 0`: no timer) or when
  ## `alt` completes (`nil`: no alternative). Completes `true` if `fut` finished
  ## first and `false` if the timer or `alt` won; it never fails, so the caller reads
  ## the value and the error off `fut` itself.
  ##
  ## The loser is NOT cancelled -- asyncdispatch cannot -- so an abandoned `fut`
  ## drains in the background and the caller still has to dispose of it (park it,
  ## retire it, or shut the socket down), exactly as with `withTimeout`. What this
  ## adds over `withTimeout` is the SLICING: a long bound is armed a second at a
  ## time, so no spent timer outlives the exchange by more than `naviTimerSliceMs`
  ## instead of by the whole `ms`. (Unlinking the loser it shares with `withTimeout`,
  ## which has cleared both sides since Nim 2.2.10; what neither `or` nor
  ## `withTimeout` does is empty the shared closure env, which `settle` below does on
  ## either outcome.)
  ##
  ## It also APPENDS its callback instead of replacing `fut`'s callback list, so it
  ## never drops a callback the caller installed -- but for the same reason the same
  ## future must not be raced through it over and over (each lost race leaves one
  ## spent, reference-free callback behind on it); a future that is re-raced per
  ## interval, like the read a WebSocket keeps, has a race of its own (`arrives`).
  var res = newFuture[bool]("navi.withinMs")
  result = res
  if fut.finished or (alt != nil and alt.finished):
    res.complete(fut.finished)
    return
  var
    target = fut                      # NOT `fut` itself: the env must be droppable
    timer: Future[void] = nil
    deadline: MonoTime

  proc settle() {.closure, gcsafe.} =
    ## The race is over: unlink the timer and empty this env, so nothing the
    ## dispatcher still holds can reach the exchange.
    if res == nil: return             # already decided
    let won = target.finished
    if timer != nil:
      timer.clearCallbacks()          # its heap entry can no longer reach us
      timer = nil
    target = nil
    let r = res
    res = nil
    r.complete(won)

  proc tick() {.closure, gcsafe.} =
    ## A slice elapsed. Expire the wait if the deadline is up, else re-arm for what
    ## is left; the slice that just fired is spent and collectable either way.
    if res == nil: return
    let left = (deadline - getMonoTime()).inMilliseconds.int
    if left <= 0 or target.finished:
      settle()
      return
    timer = sleepAsync(min(left, naviTimerSliceMs))
    timer.addCallback(tick)

  if ms > 0:
    deadline = getMonoTime() + initDuration(milliseconds = min(ms, naviTimerMaxMs))
    timer = sleepAsync(min(ms, naviTimerSliceMs))
    timer.addCallback(tick)
  fut.addCallback(settle)
  if alt != nil: alt.addCallback(settle)

# Disable Nagle on the connection socket: without it the TLS handshake's final
# flight plus the first request stall ~40ms on the peer's delayed ACK, paid on
# every fresh (unpooled) connection.
when defined(windows):
  import std/winlean
  from std/net import isDisconnectionError
  proc setNoDelay(fd: SocketHandle) =
    setSockOptInt(fd, nativesockets.IPPROTO_TCP.int, winlean.TCP_NODELAY.int, 1)
else:
  import std/posix
  proc setNoDelay(fd: SocketHandle) =
    setSockOptInt(fd, posix.IPPROTO_TCP.int, posix.TCP_NODELAY.int, 1)

const invalidFd = AsyncFD(-1)

type
  ConnectionState = enum
    ## Teardown state for a `Conn`, checked by a parked `sslRead` to tell an error
    ## caused by our OWN teardown apart from a genuine peer/protocol fault.
    ## `shutdownConn` flips `csOpen -> csShutdown` before shutting the socket down to
    ## wake a parked read (h2 mux close, keepalive death, GOAWAY grace, connect
    ## timeout); `close`/`closeSync` then set `csClosed` and free the fd. A read that
    ## wakes to a decrypt error (SSL_ERROR_SSL on the truncated record our SHUT_RDWR
    ## leaves) after we initiated teardown must NOT raise: a failed asyncdispatch
    ## future orphans its injected stack trace at process exit (a valgrind leak), and
    ## the error is expected teardown noise, not peer corruption. So sslRead returns a
    ## clean EOF once state is past csOpen, and only raises a genuine decrypt error
    ## seen while the connection is still fully open.
    csOpen
    csShutdown
    csClosed
  ParkedRead = object
    ## One-slot holder for an in-flight read abandoned by an expired `recvWithin`
    ## (see `Conn.parked`). At most one read is ever outstanding per connection, so
    ## a single slot is the whole bookkeeping.
    fut: Future[string]

  TlsReadStep = enum
    ## What one SSL_read came to.
    tsData
    tsWantRead
    tsWantWrite
    tsEnd           ## close_notify: the peer ended the stream
    tsUncleanEnd    ## the transport ended without one (a RST, a bare FIN, a dead peer)
    tsFailed        ## a decrypt or protocol error

  ReadEnd = object
    ## How the stream ended, for all the value copies of a Conn, and what the writes have
    ## to do with it.
    unclean: bool       ## a read has reported `tsUncleanEnd`, or a read or write in
                        ## cleartext has met a reset
    met: TlsReadStep    ## over TLS: the end, once `sslRead` has met it, which can be behind data that
                        ## it returns first; `tsData` until then. Every later read reports
                        ## it from here: OpenSSL tells a fatal error only once
    unwritable: bool    ## (TLS) a write failed; see `sslWrite`
    stalled: bool       ## navi has shut the connection down, as the peer took nothing

  SendGate = object
    ## Whose turn it is to write (see `Conn.gate`).
    busy: bool
    queue: Deque[Future[void]]
    waits: ref SendWaits   ## read by `recvSome`

  Conn* = object
    fd: AsyncFD
    gate: ref SendGate
                        ## one write at a time, in call order. A WebSocket can start a
                        ## send, or answer a ping, while another send is parked:
                        ## OpenSSL refuses a different buffer then ("bad write
                        ## retry"), and pieces of two plain sends would mix. A `ref`
                        ## for the same reason as `state`.
    protocol*: string   ## ALPN-negotiated protocol ("h2" or "", meaning http/1.1)
    proxyAuth*: string  ## for the requests that this proxy reads itself: see
                        ## `absoluteFormAuth`
    readMs: int         ## per-read stall timeout in ms; 0 blocks indefinitely
    parked: ref ParkedRead
                        ## the read a `recvWithin` started and abandoned when its bound
                        ## expired. asyncdispatch cannot cancel, so an abandoned read
                        ## stays registered on the socket and WILL consume the bytes the
                        ## next read needs; handing it to the next read instead is what
                        ## makes a bounded read non-destructive here. A `ref` so every
                        ## value copy of the Conn shares the one slot, like `state`.
    state: ref ConnectionState
                        ## shared across value copies: set to csClosed by `close`,
                        ## checked by a parked `sslRead` so closing under an in-flight
                        ## read yields EOF instead of dereferencing the freed SSL (a
                        ## UAF crash). A `ref` so all copies of the Conn value observe
                        ## the same transition.
    readEnd: ref ReadEnd
                        ## shared across value copies like `state`, because the read
                        ## that sees an unclean close and the engine that has to reject a
                        ## read-until-close body hold different copies of the Conn
    when defined(ssl):
      ssl: SslPtr       ## the TLS connection; nil for plain http
      ctx: SslContext   ## the (usually shared) SSL_CTX this connection used
      ownsCtx: bool     ## true only for an unshared ctx `close` must destroy
      slot: SessionSlot ## keeps the resumption link alive for the SSL's lifetime
      hop: SslPtr       ## the https:// proxy's session that `ssl` runs inside, which
                        ## owns it (`newClientSslOver`); nil without one. An http
                        ## target has no session of its own: `ssl` is the proxy's then
      hopSlot: SessionSlot  ## `slot`, for the proxy's session

var openedConnections* {.threadvar.}: int
  ## diagnostic: TCP connections opened by this backend, counted per thread (one navi
  ## client runs per thread, so a plain global would race; readers are single-threaded)

# --- fd readiness ------------------------------------------------------

const nimIoselector {.strdefine.} = ""           # std/selectors' own switch
const epollWaits = nimIoselector == "epoll" or (nimIoselector == "" and
  ((defined(linux) and not defined(emscripten)) or defined(nuttx)))
when epollWaits:
  import std/epoll
  from std/selectors import getFd

when defined(windows):
  # Shutting a socket down ends every wait on it at once on POSIX. Windows does not
  # promise that: an overlapped send stays pending, and a readiness event stays silent,
  # until the peer does something, which may be never. So the waits are listed here, by
  # socket, for `wakeParked` to end. An entry lives from the start of a wait to its end.
  #
  # Readiness itself is not taken from std's `addRead` and `addWrite`. Both end by
  # striking the socket's number off the dispatcher, whoever has that number by then, and
  # both select an event for the socket, which has room for one: a write would take the
  # notifications of the read parked beside it. Nothing below touches a socket once
  # `wakeParked` has run for it.
  type
    EventPost = object
      ## What the thread pool needs to report a signalled event to the dispatcher.
      port, waiter: Handle
      fd: AsyncFD
      packet: pointer
    NetworkEvents = object
      ## WSANETWORKEVENTS
      events: int32
      errors: array[10, int32]
  proc wsaEnumNetworkEvents(s: SocketHandle, event: Handle, found: ptr NetworkEvents): cint
    {.stdcall, importc: "WSAEnumNetworkEvents", dynlib: "ws2_32.dll".}

  var
    parkedWaits {.threadvar.}: Table[int, seq[Future[void]]]
    writeWaits {.threadvar.}: Table[int, tuple[ready: Future[void], event: Handle]]

  proc park(fd: AsyncFD, woken: Future[void]) =
    parkedWaits.mgetOrPut(fd.int, @[]).add woken

  proc unpark(fd: AsyncFD, woken: Future[void]) =
    parkedWaits.withValue(fd.int, waits):
      let i = waits[].find(woken)
      if i >= 0: waits[].del(i)
      if waits[].len == 0: parkedWaits.del(fd.int)

  proc wakeParked(fd: AsyncFD) =
    ## End every wait on `fd`, which must still be open.
    var write: tuple[ready: Future[void], event: Handle]
    if writeWaits.pop(fd.int, write):
      discard wsaEventSelect(fd.SocketHandle, 0, 0)
      discard setEvent(write.event)              # so that the pool lets go of it
    var woken: seq[Future[void]]
    if parkedWaits.pop(fd.int, woken):
      for fut in woken:
        if not fut.finished: fut.complete()

  proc wakeable(fd: AsyncFD, io: Future[void]): Future[void] =
    ## `io`, or its end by `wakeParked`; `io` itself may still be pending then.
    if io.finished: return io
    let fut = newFuture[void]("navi.wakeable")
    park(fd, fut)
    io.addCallback(proc() {.gcsafe.} =
      if io.failed:
        let e = io.error                       # observed, whoever still waits
        if not fut.finished:
          unpark(fd, fut)
          fut.fail(e)
      elif not fut.finished:
        unpark(fd, fut)
        fut.complete())
    fut

  proc wakeable(fd: AsyncFD, io: Future[string]): Future[string] =
    ## `io`, or an end of the stream once `wakeParked` ends it.
    if io.finished: return io
    let fut = newFuture[string]("navi.wakeable")
    let woken = newFuture[void]("navi.woken")
    park(fd, woken)
    woken.addCallback(proc() {.gcsafe.} =
      if not fut.finished: fut.complete(""))
    io.addCallback(proc() {.gcsafe.} =
      if not woken.finished:
        unpark(fd, woken)
        woken.clearCallbacks()                 # which reach it, and what was read
      if io.failed:
        let e = io.error
        if not fut.finished: fut.fail(e)
      elif not fut.finished: fut.complete(io.read))
    fut

  proc waitRead(fd: AsyncFD): owned(Future[void]) =
    ## Complete once `fd` is readable: a receive of no bytes ends when there is
    ## something to receive, and takes none of it. The socket's end and its errors count,
    ## for the read that follows to report.
    let fut = newFuture[void]("navi.waitRead")
    var ol = newCustom()
    ol.data = CompletionData(fd: fd,
      cb: proc(_: AsyncFD, _: DWORD, _: OSErrorCode) {.gcsafe.} =
        if not fut.finished:
          unpark(fd, fut)
          fut.complete())
    var nothing: char
    var buf = TWSABuf(len: 0, buf: cast[cstring](addr nothing))
    var received, flags: DWORD
    let started = WSARecv(fd.SocketHandle, addr buf, 1, addr received, addr flags,
                          cast[POVERLAPPED](ol), nil) == 0
    let err = if started: OSErrorCode(ERROR_IO_PENDING) else: osLastError()
    if err.int32 == ERROR_IO_PENDING:
      # Also when it is done already: its packet comes all the same, and the dispatcher
      # takes one a turn, so going on without it would let them pile up.
      park(fd, fut)
    else:
      GC_unref(ol)
      if {SocketFlag.SafeDisconn}.isDisconnectionError(err) or
         err.int32 == WSAETIMEDOUT: fut.complete()
      else: fut.fail(newOSError(err))
    fut

  {.push stackTrace: off.}
  proc postEvent(param: pointer, timedOut: int32) {.stdcall.} =
    ## On a thread of the pool.
    let post = cast[ptr EventPost](param)
    discard postQueuedCompletionStatus(post.port, 0, cast[ULONG_PTR](post.fd), post.packet)
  {.pop.}

  proc waitWrite(fd: AsyncFD): owned(Future[void]) =
    ## Complete once `fd` is writable, for a write that the socket has just refused.
    ## Winsock can only tell through an event. A socket has one, so everyone who waits
    ## for the same socket gets the same future.
    writeWaits.withValue(fd.int, waiting): return waiting.ready
    let fut = newFuture[void]("navi.waitWrite")
    let event = wsaCreateEvent()
    if event == 0: raiseOSError(osLastError())
    let post = cast[ptr EventPost](allocShared0(sizeof(EventPost)))
    var ol = newCustom()
    ol.data = CompletionData(fd: fd,
      cb: proc(_: AsyncFD, _: DWORD, _: OSErrorCode) {.gcsafe.} =
        # Comes exactly once, for `event` is waited for once and always signalled: by
        # the socket or by `wakeParked`.
        discard unregisterWait(post.waiter)
        deallocShared(post)
        if not fut.finished:
          writeWaits.del(fd.int)
          # Marks the events as seen. Otherwise the end of what the peer sends (FD_CLOSE),
          # which makes no room, would end every later wait at once.
          var found: NetworkEvents
          discard wsaEnumNetworkEvents(fd.SocketHandle, event, addr found)
          discard wsaEventSelect(fd.SocketHandle, 0, 0)
          unpark(fd, fut)
          fut.complete()
        discard wsaCloseEvent(event))
    post.port = getGlobalDispatcher().getIoHandler()
    post.fd = fd
    post.packet = cast[pointer](ol)
    # The event stays signalled, so nothing is missed between these two.
    var err: OSErrorCode
    if wsaEventSelect(fd.SocketHandle, event, FD_WRITE or FD_CLOSE) != 0:
      err = osLastError()
    elif not registerWaitForSingleObject(addr post.waiter, event, postEvent, post,
        INFINITE, WT_EXECUTEINWAITTHREAD or WT_EXECUTEONLYONCE):
      err = osLastError()
      discard wsaEventSelect(fd.SocketHandle, 0, 0)
    if err.int32 != 0:
      GC_unref(ol)
      deallocShared(post)
      discard wsaCloseEvent(event)
      raiseOSError(err)
    writeWaits[fd.int] = (fut, event)
    park(fd, fut)
    fut
else:
  when epollWaits:
    # std asks epoll for EPOLLRDHUP with every wait, and unregisters a socket when nothing
    # but that is reported: a write that was parked when the peer finished talking was
    # never told that there is room again (reproduced on Nim 2.2.10). So it is taken out
    # of std's request here whenever that covers a write. std sees no difference, for it
    # still handles all that is asked for. A read needs no EPOLLRDHUP, as the end of the
    # stream is readable.
    var epollParked {.threadvar.}: Table[int, tuple[reads, writes: int]]
      ## What std has registered for a socket, as far as navi waits for it.

    proc dropRdHup(fd: AsyncFD) =
      let parked = epollParked.getOrDefault(fd.int)
      if parked.writes == 0: return
      var event = EpollEvent(events: EPOLLOUT)
      if parked.reads > 0: event.events = event.events or EPOLLIN
      event.data.u64 = fd.uint                   # as std tells the sockets apart
      discard epoll_ctl(getGlobalDispatcher().getIoHandler().getFd().cint,
                        EPOLL_CTL_MOD, fd.cint, addr event)

    proc waitBegan(fd: AsyncFD, forWrite: bool) =
      ## Right after std was asked to wait.
      let parked = addr epollParked.mgetOrPut(fd.int, (0, 0))
      if forWrite: inc parked.writes else: inc parked.reads
      dropRdHup(fd)

    proc waitEnded(fd: AsyncFD, forWrite: bool) =
      epollParked.withValue(fd.int, parked):
        if forWrite: dec parked.writes else: dec parked.reads
        if parked.reads == 0 and parked.writes == 0: epollParked.del(fd.int)
        elif not forWrite:
          # std renews its request for the write once its callbacks are done, and runs
          # what is queued here after that, before it waits again.
          callSoon(proc() {.gcsafe.} = dropRdHup(fd))
  else:
    template waitBegan(fd: AsyncFD, forWrite: bool) = discard
    template waitEnded(fd: AsyncFD, forWrite: bool) = discard

  proc wakeable[T](fd: AsyncFD, io: Future[T]): Future[T] =
    ## `io`, a send or receive of std's own, which a shutdown ends by itself.
    when epollWaits:
      if not io.finished:
        const forWrite = T is void
        waitBegan(fd, forWrite)
        io.addCallback(proc() {.gcsafe.} = waitEnded(fd, forWrite))
    io

  proc waitRead(fd: AsyncFD): owned(Future[void]) =
    ## Complete once `fd` is readable. One-shot: the callback returns true so the
    ## dispatcher drops it after firing.
    let fut = newFuture[void]("navi.waitRead")
    addRead(fd, proc(f: AsyncFD): bool =
      waitEnded(fd, forWrite = false)
      if not fut.finished: fut.complete()
      true)
    waitBegan(fd, forWrite = false)
    fut

  proc waitWrite(fd: AsyncFD): owned(Future[void]) =
    let fut = newFuture[void]("navi.waitWrite")
    addWrite(fd, proc(f: AsyncFD): bool =
      waitEnded(fd, forWrite = true)
      if not fut.finished: fut.complete()
      true)
    waitBegan(fd, forWrite = true)
    fut

proc closeFd(fd: AsyncFD) =
  ## Close a connection's socket. Nothing may wait for it any more after that: its number
  ## goes to the next socket this process opens.
  when defined(windows): wakeParked(fd)
  closeSocket(fd)

proc shutdownFd(c: Conn) =
  ## The raw SHUT_RDWR, with no state check: `close` flags `csClosed` before it
  ## shuts the socket down to wake a parked read, so it cannot go through the
  ## guarded `shutdownConn` below.
  if c.fd == invalidFd: return
  when defined(windows):
    discard winlean.shutdown(c.fd.SocketHandle, 2)          # SD_BOTH
    wakeParked(c.fd)
  else:
    discard posix.shutdown(c.fd.SocketHandle, posix.SHUT_RDWR)

proc shutdownConn*(c: Conn) =
  ## Shut the socket down in both directions so a pending read or write unblocks
  ## with EOF/error. Used to wake the h2 mux's background reader on client close so
  ## it exits its loop (and does the real close itself) instead of being left
  ## suspended on a closed fd, which would crash at process teardown. Does not free
  ## anything; `close`/`closeSync` still run afterward. Flags `csShutdown` first so a
  ## parked sslRead woken by the shutdown treats the decrypt error on our truncated
  ## final record as clean EOF (teardown noise) rather than raising a failed future
  ## whose stack trace would be orphaned at exit; the SSL itself is still valid here.
  ##
  ## A no-op once the connection is closed: `freeConn` does not clear the value
  ## copies' `fd`, so shutting down after it ran would hit whatever descriptor the
  ## process was handed next. The h2 mux drives this from several teardown paths,
  ## which can land after `close` has already freed the conn.
  if not c.state.isNil and c.state[] == csClosed: return
  if not c.state.isNil and c.state[] == csOpen: c.state[] = csShutdown
  c.shutdownFd()

proc isOpen*(c: Conn): bool =
  ## False once the connection was closed or shut down, by whoever did it.
  not c.state.isNil and c.state[] == csOpen

proc retireFailure(fut: Future[void] | Future[string]) =
  ## Observe the outcome of an abandoned read or write from a callback and drop it.
  ## Nobody will await it, and an asyncdispatch future that fails unobserved orphans its
  ## injected stack trace at process exit (a valgrind-visible leak).
  if fut.isNil: return
  fut.addCallback(proc() {.gcsafe.} =
    if fut.failed: discard fut.error)

proc boundedSend(c: Conn, fut: Future[void], size = high(int)) {.async.} =
  ## Wait until a write can go on, which must not take `readMs` without the peer taking
  ## anything. On expiry the socket is shut down, since part of a record or frame may
  ## be out: that also ends `fut`, which asyncdispatch cannot cancel.
  if c.readMs > 0 and not fut.finished:
    let waits = c.gate.waits
    let wait = beginWait(waits, size)
    defer: endWait(waits, wait)
    var limit = startSend(waits, c.fd.SocketHandle, c.readMs)
    while not await withinMs(fut, limit.waitMs):
      if limit.stalled(waits, c.fd.SocketHandle):
        retireFailure(fut)
        c.readEnd.stalled = true         # a read may learn of the end before our caller
        c.shutdownConn()
        raise newException(response.TimeoutError, writeTimeoutMsg(c.readMs))
  await fut

# --- TLS over the owned fd (ssl only) ----------------------------------

when defined(ssl):
  proc waitInput(ssl, hop: SslPtr, fd: AsyncFD): Future[void] =
    ## Wait until an SSL call that wants to read can go on. After a cut (`takeCut`) that
    ## is as soon as the event loop has had a turn.
    if takeCut(ssl, hop): sleepAsync(0) else: waitRead(fd)

  proc driveHandshake(ssl, hop: SslPtr, fd: AsyncFD, host: string, verify: bool,
                      slot: SessionSlot, state: ref ConnectionState) {.async.} =
    ## Non-blocking SSL_connect, awaiting readiness only when OpenSSL asks. Ends when
    ## `state` says that nobody wants the connection any more: a peer that keeps sending
    ## can still be read from after the socket was shut down.
    while true:
      if state[] != csOpen: raise newException(IOError, "navi: connection closed")
      ErrClearError()   # see `sslRead`: SSL_get_error is only reliable on an empty queue
      let r = SSL_connect(ssl)
      if r == 1: return
      case SSL_get_error(ssl, r)
      of SSL_ERROR_WANT_READ: await waitInput(ssl, hop, fd)
      of SSL_ERROR_WANT_WRITE: await waitWrite(fd)
      else: raise tlsHandshakeError(ValueError, ssl, host, verify, slot)

  proc sslWrite(c: Conn, data: string) {.async.} =
    var off = 0
    while off < data.len:
      # If `close` ran while we were parked, the SSL is already freed and SSL_write
      # would dereference the dangling pointer -- the same UAF `sslRead` guards
      # against, reached from the write side. A parked write survives the teardown
      # on Linux: a peer reset reports {Read, Error} with no EPOLLOUT, so the
      # dispatcher never walks the writeList, and the wake finally arrives from
      # `closeSocket` inside `freeConn`, i.e. after SSL_free. The check is at the
      # top of the loop, so it is re-run after every WANT_READ/WANT_WRITE await as
      # well as on entry. The stream layer treats the raise as a drop.
      if not c.state.isNil and c.state[] == csClosed:
        raise newException(IOError, "navi: connection closed")
      # Once a write has failed OpenSSL still holds its record, takes any other data for a
      # "bad write retry", and gives up the whole session over it, with everything that the
      # peer sent before it closed and nobody has read yet (#667).
      if c.readEnd.unwritable: raise newException(IOError, "navi: SSL_write failed")
      # OpenSSL requires the same buffer+len when retrying after WANT_WRITE; `data`
      # is captured by this async proc, so the pointer stays valid across awaits.
      ErrClearError()   # see `sslRead`: SSL_get_error is only reliable on an empty queue
      let n = SSL_write(c.ssl, cast[cstring](unsafeAddr data[off]),
                        sendLen(data.len - off).cint).int
      if n > 0:
        off += n
        c.gate.waits.accepted += n
      else:
        case SSL_get_error(c.ssl, n.cint)
        of SSL_ERROR_WANT_READ: await waitInput(c.ssl, c.hop, c.fd)
        of SSL_ERROR_WANT_WRITE:
          let parked = waitWrite(c.fd)
          if c.readMs > 0: await c.boundedSend(parked)
          else: await parked        # nothing to bound: spare the extra future
        else:
          c.readEnd.unwritable = true
          raise newException(IOError, "navi: SSL_write failed")

  proc readRecord(c: Conn, buf: pointer, len: int, n: var int): TlsReadStep =
    ## One SSL_read, without waiting: at most one TLS record.
    # OpenSSL's error queue is per THREAD, not per SSL, and `SSL_get_error` is
    # documented to be reliable only when that queue was empty before the I/O
    # call: a stale entry left by ANY earlier OpenSSL call makes it report
    # SSL_ERROR_SSL for what is really a would-block. One event loop drives every
    # connection here, and a teardown leaves entries behind -- the decrypt error
    # on the truncated final record after `shutdownConn`'s SHUT_RDWR (swallowed as
    # teardown noise in `sslRead`), and `SSL_shutdown` in `freeConn`. Without this
    # clear, closing ONE connection made the next read on every other live connection
    # raise "TLS read failed": a WebSocket soak lost 7 of 8 healthy h2 muxes the
    # moment the first socket closed. Clear the queue before every SSL_* call.
    ErrClearError()
    n = SSL_read(c.ssl, buf, len.cint).int
    if n > 0: return tsData
    when defined(posix): (let e = errno)       # before another call can change it
    let err = SSL_get_error(c.ssl, n.cint)
    if err != SSL_ERROR_ZERO_RETURN and hopEnded(c.hop): return tsUncleanEnd
    case err
    of SSL_ERROR_WANT_READ: tsWantRead
    of SSL_ERROR_WANT_WRITE: tsWantWrite
    of SSL_ERROR_ZERO_RETURN: tsEnd
    of SSL_ERROR_SYSCALL:
      # OpenSSL read the fd directly (SSL_set_fd), so a non-blocking socket that
      # would block surfaces here as SSL_ERROR_SYSCALL with errno EAGAIN/EWOULDBLOCK
      # -- NOT a close. This races under load: the readable event that woke
      # waitRead can be drained by another connection's callback before this
      # SSL_read runs. Treating it as EOF truncates a mid-body response (the
      # `response truncated` failure the chaos soak surfaced). It is recoverable:
      # wait for readability and retry, exactly like WANT_READ. Only a genuine
      # transport EOF (n == 0, or any other errno) is a real close. Chronos never
      # hits this because it drives OpenSSL over memory BIOs (no fd for OpenSSL to
      # EAGAIN on), which is why only the asyncdispatch backend was affected.
      when defined(posix):
        if n < 0 and (e == EAGAIN or e == EWOULDBLOCK): tsWantRead
        else: tsUncleanEnd
      else: tsUncleanEnd
    of SSL_ERROR_SSL: (if transportEnded(): tsUncleanEnd else: tsFailed)
    else: tsUncleanEnd          # any other code -> treat as EOF, unauthenticated

  const maxRecordsPerRead* = 8
    ## Small enough that many busy connections, each resumed in the same turn of the event
    ## loop, do not add up: the fairness slice cannot bound that, because every resumed
    ## reader starts a fresh one. With 32 connections flooded with 13-byte records the p99
    ## of a turn is 7 ms (3 ms with 1 record, 30 ms with 32), and more records per read
    ## bring no more throughput. Four full-size records fill the buffer first.

  proc sslRead(c: Conn): Future[string] {.async.} =
    ## One chunk of up to `naviReadBufSize` bytes; "" means the peer closed.
    ##
    ## It takes the records that are already there, up to `maxRecordsPerRead`. SSL_read returns
    ## one record at a time, and a server that flushes small messages (SSE events, say)
    ## puts each in a record of its own. Next to busy transfers each read costs its
    ## reader a turn of the event loop, so with one record per read such a stream got
    ## one message per turn, however many were waiting.
    result = newStringUninit(naviReadBufSize)   # overwritten by SSL_read then setLen: no zero-fill
    while true:
      # If `close` ran while we were parked on waitRead, the SSL is already freed.
      # Raise rather than reading through the dangling pointer (a UAF crash) -- and
      # rather than returning "" (a clean peer-EOF), which the h1 body reader would
      # take as "read more" on an unfinished stream and spin. The stream layer
      # treats this as a drop.
      if not c.state.isNil and c.state[] == csClosed:
        raise newException(IOError, "navi: connection closed")
      var got, n, taken = 0
      var step = c.readEnd.met
      while step == tsData and got < result.len and taken < maxRecordsPerRead and
            (taken == 0 or not sliceSpent()):
        step = c.readRecord(addr result[got], result.len - got, n)
        if step == tsData:
          got += n
          inc taken
      if step notin {tsWantRead, tsWantWrite}: c.readEnd.met = step
      if got > 0:
        result.setLen(got)             # the data first; an end behind it is for the next read
        return
      case step
      of tsData: discard               # not without data
      of tsWantRead:
        if not c.state.isNil and c.state[] == csShutdown:
          # Shut down, so there is nothing to wait for. Not left to the socket: a peer
          # that keeps sending can still be read from on Linux.
          c.readEnd.unclean = true
          result.setLen(0); return
        await waitInput(c.ssl, c.hop, c.fd)
        sliceRestart()                 # the loop just ran
      of tsWantWrite:
        await waitWrite(c.fd)
        sliceRestart()
      of tsEnd:
        result.setLen(0); return       # peer sent close_notify: clean EOF
      of tsUncleanEnd:
        # No close_notify, so it is recorded before it is reported: the engine still
        # gets "" (an EOF before any response must keep being classified as a
        # keep-alive race and replayed), but it can now refuse a read-until-close body
        # that ends on it (issue #426).
        c.readEnd.unclean = true
        result.setLen(0); return
      of tsFailed:
        # A decrypt/protocol error. When WE initiated teardown (shutdownConn flipped
        # the state past csOpen and SHUT_RDWR the socket under this parked read), the
        # next SSL_read decrypts the truncated final record and reports SSL_ERROR_SSL:
        # expected teardown noise, not peer corruption. Return a clean EOF -- raising
        # here fails the read future with an injected stack trace that the h2 reader's
        # teardown path then leaves orphaned at process exit (a definite valgrind leak,
        # 21 blocks in the streamdown/up/sse cells). A genuine mid-stream decrypt error
        # on a still-open connection (state == csOpen) is still surfaced as before.
        if not c.state.isNil and c.state[] != csOpen:
          result.setLen(0); return
        raise newException(IOError, "navi: TLS read failed")

proc isClosed(c: Conn): bool = not c.state.isNil and c.state[] == csClosed
  ## The copies of a `Conn` keep the number of its socket, which the next one that this
  ## process opens may have by now. So this is to be asked after every wait.

proc plainRead(c: Conn, max: int): Future[string] =
  ## One read of up to `max` bytes from a cleartext connection; "" means the peer closed.
  ## A reset is an `OSError`, unlike with the default SafeDisconn (see `outcome`).
  if c.isClosed: raise newException(IOError, "navi: connection closed")
  when defined(windows): wakeable(c.fd, recv(c.fd, max, {}))
  else:
    # std's `recv` does not look whether the socket is still ours when it is woken, and
    # `closeSocket` wakes it only after the close.
    let fut = newFuture[string]("navi.recv")
    var buf = newStringUninit(max)
    addRead(c.fd, proc(_: AsyncFD): bool =
      if c.isClosed:
        fut.fail(newException(IOError, "navi: connection closed"))
        return true
      let n = posix.recv(c.fd.SocketHandle, addr buf[0], max.cint, 0)
      if n >= 0:
        buf.setLen(n)
        fut.complete(move buf)
        return true
      let err = osLastError()
      if err.cint == EINTR or err.cint == EAGAIN or err.cint == EWOULDBLOCK: return false
      fut.fail(newOSError(err))
      true)
    wakeable(c.fd, fut)

proc isPlain(c: Conn): bool {.inline.} =
  when defined(ssl): c.ssl.isNil else: true

template outcome(c: Conn, begun: Future[string]): string =
  ## Await a read of `plainRead` or `sslRead`. A cleartext connection that failed has ended too, but not
  ## in a way that can end a body (`readEnd`). (No proc, which would copy every chunk.)
  yield begun
  if begun.failed and c.isPlain and not c.isClosed and begun.error of OSError:
    c.readEnd.unclean = true
    ""
  else: begun.read

# Byte-I/O primitives the shared tunnel drivers (backend/tunnel) mix in.
# `c` is the half-built connection: an fd, plus the session with an https:// proxy.
proc sockWrite(c: Conn, s: string): Future[void] =
  when defined(ssl):
    if not c.ssl.isNil: return sslWrite(c, s)
  wakeable(c.fd, send(c.fd, s))

proc sockReadExactly(c: Conn, n: int): Future[string] {.async.} =
  ## Read exactly `n` bytes or raise; SOCKS5 replies are fixed-size frames.
  result = ""
  while result.len < n:
    let begun = plainRead(c, n - result.len)
    let chunk = c.outcome(begun)
    if chunk.len == 0: raise newException(IOError, "navi: SOCKS5 proxy closed the connection")
    result.add chunk

proc sockReadSome(c: Conn, max: int): Future[string] {.async.} =
  ## One read of up to `max` bytes; returns "" at EOF. The CONNECT driver loops
  ## on this until the reply head is terminated, so a short read is expected. From an
  ## https:// proxy it is one TLS record, which can be longer than `max`.
  when defined(ssl):
    if not c.ssl.isNil: return await sslRead(c)
  let begun = plainRead(c, max)
  return c.outcome(begun)

proc proxyConnect(c: Conn, host: string, port: int, user, pass: string) {.async.} =
  proxyConnectDriver(c, host, port, user, pass)

proc socksConnect(c: Conn, host: string, port: int, user, pass: string) {.async.} =
  socksConnectDriver(c, host, port, user, pass)

# --- connecting ----------------------------------------------------------------
#
# Not with std's `connect`: its future is the only one that may close the socket, and it
# ends when the system gives up, after two minutes for an address that does not answer
# (#509). An `Attempt` can be dropped, and its socket closed, at any time.

type Attempt = ref object
  ## One connect under way.
  fd: AsyncFD             ## `invalidFd` if there is no socket
  settled: Future[void]   ## completes when it has connected or failed; never fails
  why: string             ## why it failed, if that is known already

proc newAttempt(): Attempt =
  Attempt(fd: invalidFd, settled: newFuture[void]("navi.dial"))

proc settle(a: Attempt) =
  if not a.settled.finished: a.settled.complete()

proc fail(a: Attempt, e: ref CatchableError) =
  a.why = e.msg.splitLines[0]
  a.settle()

when defined(windows):
  proc failure(a: Attempt): string = a.why
    ## Of a settled attempt: why it did not connect, or "".

  proc start(a: Attempt, domain: Domain, sa: ptr SockAddr, size: cint) =
    # Not std's `connect`: when that completes, it updates the socket whoever has its
    # number by then, and an error of that leaves `poll`.
    a.fd = createAsyncNativeSocket(domain, SOCK_STREAM, IPPROTO_TCP)
    if a.fd == osInvalidSocket.AsyncFD: raiseOSError(osLastError())
    let sock = a.fd.SocketHandle
    setNoDelay(sock)
    var own: Sockaddr_storage                 # ConnectEx wants a bound socket
    own.ss_family = typeof(own.ss_family)(toInt(domain))
    if bindAddr(sock, cast[ptr SockAddr](addr own), SockLen(size)) != 0:
      raiseOSError(osLastError())
    var
      connectEx: WSAPROC_CONNECTEX
      id = WSAID_CONNECTEX
      got: DWORD
    if WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, addr id, DWORD(sizeof(id)),
                addr connectEx, DWORD(sizeof(connectEx)), addr got, nil, nil) != 0:
      raiseOSError(osLastError())
    var ol = newCustom()                      # the dispatcher's, until it has called `cb`
    ol.data = CompletionData(fd: a.fd,
      cb: proc(_: AsyncFD, _: DWORD, err: OSErrorCode) {.gcsafe.} =
        # Comes for every connect, also after `drop`. The socket is closed then, and its
        # number may be another's.
        if a.fd == invalidFd: return
        if err != OSErrorCode(-1): a.fail(newOSError(err))
        else:
          const SO_UPDATE_CONNECT_CONTEXT = 0x7010
          try:
            setSockOptInt(a.fd.SocketHandle, SOL_SOCKET.int, SO_UPDATE_CONNECT_CONTEXT, 1)
            a.settle()
          except CatchableError as e: a.fail(e))
    if not connectEx(sock, sa, size, nil, 0, nil, cast[POVERLAPPED](ol)):
      let err = osLastError()
      if err.int32 != ERROR_IO_PENDING:
        GC_unref(ol)
        raiseOSError(err)

  proc dial(ip: string, port: int): Attempt =
    ## Start to connect to a numeric address.
    result = newAttempt()
    try:
      let domain = if ':' in ip: Domain.AF_INET6 else: Domain.AF_INET
      let ai = getAddrInfo(ip, Port(port), domain, SOCK_STREAM, IPPROTO_TCP)
      defer: freeAddrInfo(ai)
      result.start(domain, ai.ai_addr, cint(ai.ai_addrlen))
    except CatchableError as e: result.fail(e)
else:
  proc failure(a: Attempt): string =
    ## Of a settled attempt: why it did not connect, or "".
    if a.why.len == 0:
      let err = getSockOptInt(a.fd.SocketHandle, SOL_SOCKET.int, SO_ERROR.int)
      if err != 0: a.why = osErrorMsg(OSErrorCode(err))
      else:
        # SO_ERROR tells an error once, and std asks for it when epoll reports nothing but
        # an error, as for an ICMP "no route to host". That passed for a success (#508).
        var peer: Sockaddr_storage
        var size = SockLen(sizeof(peer))
        if getpeername(a.fd.SocketHandle, cast[ptr SockAddr](addr peer), addr size) != 0:
          a.why = "the address cannot be reached"
    a.why

  proc start(a: Attempt, domain: Domain, protocol: cint, sa: ptr SockAddr,
             size: SockLen) =
    let sock = createNativeSocket(toInt(domain), SOCK_STREAM.toInt, protocol)
    if sock == osInvalidSocket: raiseOSError(osLastError())
    try:
      sock.setBlocking(false)
      noSigPipe(sock)
      if domain != Domain.AF_UNIX: setNoDelay(sock)
      register(sock.AsyncFD)              # fails when there are too many descriptors
    except CatchableError:
      sock.close()
      raise
    a.fd = sock.AsyncFD
    if cConnect(sock, sa, size) == 0: a.settle()
    elif errno notin [EINPROGRESS, EINTR]: raiseOSError(osLastError())
    else:
      # A connect on this machine is often over by now.
      var pfd = initPollFd(sock, pollWrite)
      if pollWait(addr pfd, 1, 0) > 0: a.settle()
      else: waitWrite(a.fd).addCallback(proc() {.gcsafe.} = a.settle())

  proc dial(path: string): Attempt =
    ## Start to connect to a Unix socket. Raises for a path that cannot be one.
    var sa = unixAddr(path)
    result = newAttempt()
    try: result.start(Domain.AF_UNIX, 0, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa)))
    except CatchableError as e: result.fail(e)

  proc dial(ip: string, port: int): Attempt =
    ## Start to connect to a numeric address.
    result = newAttempt()
    try:
      let ai = getAddrInfo(ip, Port(port), AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP)
      defer: freeAddrInfo(ai)
      result.start((if ':' in ip: Domain.AF_INET6 else: Domain.AF_INET),
                   posix.IPPROTO_TCP, ai.ai_addr, SockLen(ai.ai_addrlen))
    except CatchableError as e: result.fail(e)

proc drop(a: Attempt) =
  ## Give up on an attempt, whatever its state.
  if a.fd != invalidFd: closeSocket(a.fd)
  a.fd = invalidFd

proc unixConnect(path: string, gaveUp: Future[void]): Future[AsyncFD] {.async.} =
  when not defined(posix): checkUnixPath(path)      # raises
  else:
    let attempt = dial(path)
    if not await withinMs(attempt.settled, 0, gaveUp):
      attempt.drop()
      raise newException(IOError, "navi: the connect was given up")
    let why = attempt.failure
    if why.len == 0: return attempt.fd
    attempt.drop()
    raise newException(IOError,
      "navi: could not connect to Unix socket " & path & ": " & why)

proc happyConnect*(ips: seq[string], port: int, gaveUp: Future[void] = nil):
    Future[tuple[fd: AsyncFD, idx: int]] {.async.} =
  ## Happy Eyeballs (RFC 8305): start non-blocking connects to `ips` (already
  ## interleaved by family) staggered by ~250ms, and return the (fd, index) of the
  ## first to complete, so a slow or blackholed address does not stall the others. The
  ## others are closed at once, and so are all of them once `gaveUp` completes, which
  ## fails the race. The overall bound is applied by the caller.
  if ips.len == 0:
    raise newException(IOError, "navi: no address to connect to")
  var
    inflight: seq[tuple[attempt: Attempt, idx: int]]
    nextIdx = 0
    lastStart: MonoTime
    lastErr = "no address"
    waker: Future[void]

  proc wake() {.closure, gcsafe.} =
    if waker != nil and not waker.finished: waker.complete()

  if gaveUp != nil: gaveUp.addCallback(wake)
  try:
    while true:
      if gaveUp != nil and gaveUp.finished:
        raise newException(IOError, "navi: the connect was given up")
      # First success wins; failures are dropped.
      var i = 0
      while i < inflight.len:
        let (attempt, idx) = inflight[i]
        if not attempt.settled.finished: inc i
        else:
          inflight.delete(i)
          let why = attempt.failure
          if why.len == 0: return (attempt.fd, idx)
          lastErr = why
          attempt.drop()
      # Start the next attempt: the first at once; the rest when nothing is in
      # flight or the stagger window has elapsed.
      let sinceLast = (getMonoTime() - lastStart).inMilliseconds.int
      if nextIdx < ips.len and (inflight.len == 0 or sinceLast >= heAttemptDelayMs):
        let idx = nextIdx
        inc nextIdx
        lastStart = getMonoTime()
        let attempt = dial(ips[idx], port)
        inflight.add (attempt, idx)
        attempt.settled.addCallback(wake)
        continue
      if inflight.len == 0:
        break                       # nothing pending and nothing left to start
      waker = newFuture[void]("navi.he.wake")
      var timer: Future[void] = nil
      if nextIdx < ips.len:
        timer = sleepAsync(max(1, heAttemptDelayMs - sinceLast))
        timer.callback = wake
      await waker
      if timer != nil: timer.clearCallbacks()
  finally:
    waker = nil
    for e in inflight: e.attempt.drop()
  raise newException(IOError, "navi: could not connect: " & lastErr)

proc closeSync*(c: Conn)      # forward decl: connect's timeout cleanup reclaims with it

proc connect*(host: string, port: int, tls: bool, cfg: TlsConfig,
              proxy: ProxyTarget, alpn: seq[string] = @[],
              connectMs = 0, readMs = 0, totalMs = 0,
              abort: CancelToken = nil): Future[Conn] {.async.} =
  ## Dial `host:port` (or the proxy), upgrading to TLS for https with a CONNECT
  ## tunnel when proxied. The handshake completes here so the ALPN result (h2 vs
  ## http/1.1) is known before any request. `connectMs` bounds establishment (TCP
  ## + TLS); `readMs` is stored for per-read timeouts. `totalMs` is enforced by the
  ## async entry's `guard`, so it is accepted for signature parity with the other
  ## backends but unused here. TLS requires `-d:ssl`. Raises `ClientClosedError` if the
  ## client that `cfg` belongs to is closed, before or during the connect, and
  ## `RequestCancelledError` once `abort` is tripped.
  discard totalMs
  requireOpen(cfg.contextStore)
  throwIfCancelled(abort)
  inc openedConnections
  var conn: Conn
  conn.fd = invalidFd
  conn.readMs = readMs
  conn.proxyAuth = proxy.absoluteFormAuth(tls)
  conn.gate = (ref SendGate)(waits: new(SendWaits))
  conn.state = new(ConnectionState)   # csOpen; shared teardown state (see Conn.state)
  conn.parked = new(ParkedRead)       # empty; filled only by an expired `recvWithin`
  conn.readEnd = new(ReadEnd)         # see closedCleanly
  # Completed by whatever gives up on `establish`: a connectMs that is up, a client that
  # was closed or a request that was given up. asyncdispatch cannot cancel, so this is how
  # the still-running `establish` learns that its result has no owner any more (#443), and
  # closes the sockets it has under way (#509).
  let gaveUp = newFuture[void]("navi.connect.gaveUp")

  proc abandonedNow(): bool =
    ## Whether the caller has already stopped waiting for this connect. `conn.state`
    ## covers a teardown that flipped the shared state off csOpen. `establish`
    ## checks this wherever it would otherwise start NEW work -- another
    ## Happy-Eyeballs race, another TLS handshake -- so an abandoned connect cannot
    ## keep hitting the origin behind the caller's back.
    gaveUp.finished or (not conn.state.isNil and conn.state[] != csOpen)

  proc abandonedErr(): ref response.TimeoutError =
    ## The error the abandoned `establish` fails with. Nobody awaits that future (the
    ## caller is already unwinding on its own TimeoutError and the backstop callback
    ## just observes the outcome), so this only ever shows up in a debugger; it is the
    ## caller's error type so the message stays truthful if it ever does surface.
    newException(response.TimeoutError, connectTimeoutMsg(connectMs))

  proc tearDownAttempt(fd: AsyncFD) =
    ## Release a half-built connection. Nothing here has a destructor and a
    ## value-type `Conn` is simply dropped when `establish` raises, so a failed
    ## handshake or verification must hand back the SSL, an UNSHARED SSL_CTX (a
    ## shared one belongs to the client's context store) and the socket itself, or
    ## every retry leaks one of each. Used by both branches of `establish`.
    when defined(ssl):
      freeFailedSsl(conn.ssl, conn.hop)
      conn.ssl = nil
      conn.hop = nil
      conn.readEnd[] = ReadEnd()      # the next one's is its own
      if conn.ownsCtx and not conn.ctx.isNil: conn.ctx.destroyContext()
      conn.ctx = nil
      conn.ownsCtx = false
    if fd != invalidFd: closeFd(fd)
    conn.fd = invalidFd

  proc establish() {.async.} =
    if proxy.kind == pkUnix:
      conn.fd = await unixConnect(proxy.host, gaveUp)
      # Nothing owns this socket any more, so hand it back instead of running a TLS
      # handshake (SSL_CTX, mTLS, pin checks) on it.
      if abandonedNow():
        tearDownAttempt(conn.fd)
        raise abandonedErr()
      if tls:
        try:
          when defined(ssl):
            (conn.ctx, conn.ownsCtx) = obtainContext(cfg.contextStore, cfg, alpn)
            conn.slot = resumeSlot(cfg, host & ":" & $port)
            conn.ssl = newClientSsl(conn.ctx, conn.fd.SocketHandle, host,
                                    cfg.wantsVerify, conn.slot)
            await driveHandshake(conn.ssl, nil, conn.fd, host, cfg.wantsVerify,
                                 conn.slot, conn.state)
            verifyPeer(conn.ssl, host, cfg.wantsVerify, conn.slot)
            postHandshakeVerify(conn.ssl, host, cfg, conn.slot)
            conn.protocol = negotiatedProtocol(conn.ssl)
          else:
            raise newException(ValueError, "navi: https requires compiling with -d:ssl")
        except CatchableError:
          # Unlike the TCP branch there is no second address to fall back to, so
          # reclaim the attempt and let the failure propagate. The caller is
          # unwinding on it and cannot reach the conn, which is why this has to
          # happen here (the connectMs backstop below only covers a TIMED-OUT
          # establish, not a failed one).
          tearDownAttempt(conn.fd)
          raise
      return
    let dialHost = if proxy.isSet: proxy.host else: host
    let dialPort = if proxy.isSet: proxy.port else: port
    let found = await lookUpAsync(dialHost, gaveUp)
    if found.why.len > 0: raise unresolved(dialHost, found.why)
    var pool = found.ips
    var lastErr: ref CatchableError
    # Happy-Eyeballs TCP race, then proxy/TLS on the winner; on a *handshake*
    # failure drop that address and re-race the rest (as sync's connectAcross does).
    while pool.len > 0:
      # Never start another attempt for a caller that has already given up: a
      # connectMs that fired mid-handshake would otherwise land here via the `except`
      # below and run a whole new TCP race plus a new TLS handshake (SSL_CTX, mTLS,
      # SPKI pin) against the origin, once per remaining address, after the caller
      # raised TimeoutError and moved on (issue #443).
      if abandonedNow(): raise abandonedErr()
      var fd: AsyncFD
      var idx: int
      try:
        (fd, idx) = await happyConnect(pool, dialPort, gaveUp)
      except CatchableError as e:
        # Nothing connected. An address that did answer and then failed says more
        # than the ones that never did.
        raise (if lastErr.isNil: e else: lastErr)
      # It may have been given up just as it was won.
      if abandonedNow():
        closeSocket(fd)
        conn.fd = invalidFd
        raise abandonedErr()
      conn.fd = fd
      try:
        if proxy.tls:
          when defined(ssl):
            # Verified before the first byte of the CONNECT, the credentials or the
            # request is written (#483).
            let (hopCtx, hopOwned) = obtainProxyContext(cfg)
            conn.hopSlot = proxyResumeSlot(cfg, proxy.host, proxy.port)
            try:
              try:
                conn.ssl = newClientSsl(hopCtx, fd.SocketHandle, proxy.host, true,
                                        conn.hopSlot)
              finally:
                # The SSL holds its own reference, so an unshared context can go.
                if hopOwned: hopCtx.destroyContext()
              await driveHandshake(conn.ssl, nil, fd, proxy.host, true, conn.hopSlot,
                                   conn.state)
              verifyPeer(conn.ssl, proxy.host, true, conn.hopSlot)
            except CatchableError as e:
              blameProxy(e)
              raise
            # Do not hand credentials over for a caller that has given up.
            if abandonedNow(): raise abandonedErr()
          else:
            raise newException(ValueError, "navi: an https:// proxy requires -d:ssl")
        # SOCKS5 tunnels every target; an HTTP proxy only what needs a CONNECT.
        if proxy.kind == pkSocks5:
          await socksConnect(conn, host, port, proxy.user, proxy.pass)
        elif proxy.usesConnect(tls):
          await proxyConnect(conn, host, port, proxy.user, proxy.pass)
        # A tunnel that completed just as the deadline fired must not be followed by a
        # fresh handshake either; `tearDownAttempt` in the `except` closes the fd.
        if abandonedNow(): raise abandonedErr()
        if tls:
          when defined(ssl):
            # A CONNECT tunnel (HTTP proxy) and a SOCKS5 tunnel are both transparent
            # once established: the TLS handshake runs end-to-end to the origin, so
            # ALPN belongs on it -- offer the normal list to reach h2 (parity with the
            # sync and chronos backends).
            (conn.ctx, conn.ownsCtx) = obtainContext(cfg.contextStore, cfg, alpn)
            conn.slot = resumeSlot(cfg, host & ":" & $port)
            if conn.ssl.isNil:
              conn.ssl = newClientSsl(conn.ctx, fd.SocketHandle, host,
                                    cfg.wantsVerify, conn.slot)
            else:
              let hop = conn.ssl       # `newClientSslOver` owns it from here on
              conn.ssl = nil
              conn.ssl = newClientSslOver(conn.ctx, hop, host, cfg.wantsVerify,
                                          conn.slot)
              conn.hop = hop
            await driveHandshake(conn.ssl, conn.hop, fd, host, cfg.wantsVerify,
                                 conn.slot, conn.state)
            # The slot makes a rejection evict this peer's cached session (#440).
            verifyPeer(conn.ssl, host, cfg.wantsVerify, conn.slot)
            postHandshakeVerify(conn.ssl, host, cfg, conn.slot)  # pin + callback
            conn.protocol = negotiatedProtocol(conn.ssl)
          else:
            raise newException(ValueError, "navi: https requires compiling with -d:ssl")
        return                                   # established
      except CatchableError as e:
        # Tear down this attempt (the SSL_CTX has no destructor, so a failed
        # handshake would leak an unshared one), then try the remaining addresses.
        tearDownAttempt(fd)
        pool.delete(idx)
        lastErr.keepFailure(e)
    raise lastErr

  # On a connect timeout the establish future is abandoned (asyncdispatch has no
  # cancellation): it keeps running in the background. If it later SUCCEEDS, conn.fd
  # is a live socket (and conn.ssl a live TLS session) with no owner -- the caller
  # is unwinding on the TimeoutError, and a value-type Conn has no destructor, so
  # nothing else will ever close it and the fd leaks. This bites hard when a chaos
  # flood (h2 headerbomb) starves the event loop enough to push otherwise-fast
  # loopback connects past connectMs: every such connect leaks a socket, which the
  # chaos FD assertion catches. Reclaim the conn when the abandoned establish
  # settles; a failed establish already closed its own fd, so closeSync then no-ops.
  let estFut = establish()
  # Closing the client, or giving the request up, is one more way for the wait to end,
  # handled like the timeout.
  let quit = proc() {.closure, gcsafe, raises: [].} =
    {.cast(raises: []).}:
      shutdownConn(conn)
      if not gaveUp.finished: gaveUp.complete()
  let hook = onClose(cfg.contextStore, quit)
  let aborting = abort.armHook(quit)
  defer:
    forget(cfg.contextStore, hook)
    abort.disarmHook(aborting)
    if not gaveUp.finished: gaveUp.complete()     # lets go of who waited for it
  if not await withinMs(estFut, connectMs, gaveUp):
    # The establish future is abandoned here (asyncdispatch has no cancellation). It
    # is typically parked in the TLS handshake against a peer too busy to answer -- an
    # h2 headerbomb flood can starve even loopback handshakes past connectMs -- and if
    # left alone it never completes, pinning its socket for the whole process: a
    # value-type Conn has no destructor to reclaim it, so the fd leaks (the chaos FD
    # assertion catches exactly this). Shut the socket down so the parked handshake
    # errors out and runs establish's own teardown (which closes the fd); the callback
    # is the backstop for the race where establish instead SUCCEEDS right at the
    # deadline, leaving a fully-built conn with no owner.
    #
    # `shutdownConn` only wakes an attempt we already hold an fd for. `gaveUp` ends a TCP
    # race and closes its sockets, and `establish` stops at its next checkpoint instead of
    # walking the remaining addresses with a race and a TLS handshake each (issue #443).
    # Not `quit()`: kept past an `await`, that closure is in a cycle with what it captures,
    # which `--mm:arc` never frees.
    shutdownConn(conn)
    if not gaveUp.finished: gaveUp.complete()
    estFut.addCallback(proc() {.gcsafe.} =
      {.cast(gcsafe).}:
        # The orphan now fails by design, and an asyncdispatch future that fails with
        # nobody reading its error orphans the injected stack trace at process exit (a
        # valgrind-visible leak, the same reason `retireFailure` exists), so observe it
        # here. `closeSync` is idempotent on `state`, so this reclaims the conn exactly
        # once however establish ended.
        if estFut.failed: discard estFut.error
        closeSync(conn))
    if cfg.contextStore.isClosed: raise closedError()
    throwIfCancelled(abort)
    raise newException(response.TimeoutError, connectTimeoutMsg(connectMs))
  if cfg.contextStore.isClosed or abort.cancelled:
    # While `establish` was finishing: too late to use.
    if estFut.failed: discard estFut.error else: closeSync(conn)
    throwIfCancelled(abort)
    raise closedError()
  await estFut
  return conn

template yieldSlice() =
  ## Give the event loop a turn when this thread's connection I/O has run a whole
  ## fairness slice without one (see `fairness`). A zero-length sleep is a timer
  ## that is already due, so it resumes us from the next `poll()`, after the
  ## dispatcher has serviced every ready fd.
  if sliceSpent():
    await sleepAsync(0)
    sliceRestart()

proc fairYield*(): Future[void] {.async.} =
  ## The connection layer's fairness check as a standalone step: yields to the
  ## event loop only when this thread's I/O has used up its slice. `recvSome` and
  ## `sendAll` run the same check inline; this is the hook for code that loops on
  ## work which can complete without parking, and what the unit tests drive.
  yieldSlice()

template awaitFairVoid(fut: typed) =
  ## Await an I/O future, restarting the fairness slice when it really parked: a
  ## resume from a pending future means the event loop ran in between.
  let ioFut = fut
  let parks = not ioFut.finished
  await ioFut
  if parks: sliceRestart()

proc takeTurn(gate: ref SendGate) {.async.} =
  if gate.isNil: discard          # a Conn that was never connected: `writeOut` refuses
  elif not gate.busy: gate.busy = true
  else:
    let turn = newFuture[void]("navi.sendTurn")
    gate.queue.addLast turn
    await turn                    # `busy` stays set: the turn is handed over

proc endTurn(gate: ref SendGate) =
  if gate.isNil: return
  if gate.queue.len > 0: gate.queue.popFirst().complete()
  else: gate.busy = false

template writeOut(c: Conn, data: string) =
  ## The write itself, for `sendAll`, which has the turn. A template, since an async
  ## proc would copy all of `data` once more.
  block written:
    when defined(ssl):
      if not c.ssl.isNil:
        awaitFairVoid(sslWrite(c, data))
        break written
    # A conn with no TLS session and no valid fd is closed/half-established (e.g. a
    # connection whose ALPN never resolved under event-loop starvation, mis-routed
    # onto the h1 path). Raise a typed transport error instead of writing to a dead
    # fd, so the h1 write-time classifier tears it down and retries on a fresh conn.
    # `freeConn` closes the fd without clearing the value copies' `fd` field, so a
    # send that raced a close still holds a live-looking descriptor number that the
    # process may already have handed to something else: the shared state flag, not
    # the number, is the authority (the plaintext twin of the `sslWrite` guard).
    if c.fd == invalidFd or c.state.isNil or c.state[] == csClosed:
      raise newException(IOError, "navi: send on a closed connection")
    var off = 0
    while off < data.len:
      if c.isClosed:                             # by `close`, during the last wait
        raise newException(IOError, "navi: connection closed")
      when defined(posix):
        # Straight to the socket, like `sslWrite`, waiting only when it is full. The
        # send of asyncdispatch waits even if there is room, which would look like a
        # peer that is slow to take a WebSocket ping, and it keeps to itself both how
        # much of `data` is gone and that the peer has reset the connection.
        let n = posix.send(c.fd.SocketHandle, unsafeAddr data[off],
                           sendLen(data.len - off), MSG_NOSIGNAL)
        if n > 0:
          off += n
          c.gate.waits.accepted += n
        elif errno == EAGAIN or errno == EWOULDBLOCK:
          let room = waitWrite(c.fd)
          if c.readMs > 0: awaitFairVoid(c.boundedSend(room))
          else: awaitFairVoid(room)
        elif errno != EINTR:
          # The write takes the error, and a read then sees a plain end. EPIPE: the end came
          # before the reset. (macOS always says that, but reports the reset to the read.)
          if errno == ECONNRESET: c.readEnd.unclean = true
          raise newException(IOError, "navi: socket write failed: " &
                             osErrorMsg(osLastError()))
      else:
        # The pointer overload, not `send(fd, string)`: a WSASend that completes at once
        # finishes the pointer future in place, but the string wrapper completes its own
        # future from a `callSoon` callback, so it looks parked and restarted the slice
        # on every write. asyncdispatch drains its callback queue in a loop without
        # servicing timers, so an upload whose send buffer kept draining ran back to
        # back inside that loop and never yielded (a 1 ms ticker saw one tick in
        # 300 ms). `data` lives in this proc's environment until the await returns; an
        # abandoned piece needs the callback to keep it alive.
        let n = if c.readMs > 0: min(stallChunk, data.len - off)
                else: sendLen(data.len - off)
        let piece = send(c.fd, unsafeAddr data[off], n, {})
        if not piece.finished:
          piece.addCallback(proc() {.gcsafe.} = discard data.len)
        awaitFairVoid(c.boundedSend(wakeable(c.fd, piece), data.len))
        if not piece.finished:                   # woken by a shutdown
          raise newException(IOError, "navi: connection closed")
        off += n
        c.gate.waits.accepted += n

proc sendAll*(c: Conn, data: string, fair = true): Future[void] {.async.} =
  ## Write all of `data`, each wait bounded by `readMs` when set (see `boundedSend`).
  ## Writes on one Conn go out one after the other, in call order (`Conn.gate`).
  ## `sslWrite` writes straight to the fd and only parks on WANT_WRITE, so an upload
  ## whose send buffer keeps draining never returns to the loop on its own; with `fair`
  ## (the default) the call yields once the write is done if the thread's slice is
  ## spent (#462). The write is issued first, synchronously, so concurrent un-awaited
  ## `sendAll` calls on one Conn start writing in call order: a WebSocket's automatic
  ## pong or Close reply cannot overtake a frame the user sent before it. The h2 mux
  ## passes `fair = false` and runs the yield itself before it records a stream as on
  ## the wire.
  let gate = c.gate
  awaitFairVoid(gate.takeTurn())
  try: c.writeOut(data)
  finally: gate.endTurn()
  if fair: yieldSlice()

proc rearm*(c: var Conn, readMs = 0, totalMs = 0) =
  ## Re-apply the current config's read timeout to a connection taken from the idle
  ## pool, so a reused connection honors navi's live-config contract rather than the
  ## value it was opened with (issue #360). `totalMs` is accepted for signature parity
  ## with the sync backend but ignored: the async entry's outer `guard` enforces the
  ## whole-request deadline, so there is no per-conn deadline to re-arm here.
  discard totalMs
  c.readMs = readMs

proc closedCleanly*(c: Conn): bool =
  ## Whether this connection was ended on purpose. True until a TLS read sees the
  ## transport die without a close_notify (issue #426), or one in cleartext fails, on a
  ## reset for example (issue #522): a bare FIN is all that plain http has. The engine
  ## consults it before accepting a body that is delimited by the close itself.
  c.readEnd.isNil or not c.readEnd.unclean

proc peerStalled*(c: Conn): bool = not c.readEnd.isNil and c.readEnd.stalled
  ## Whether navi ended the connection because the peer took nothing for `timeouts.read`.
  ## That is why a read has come to the end of it then.

proc startRead(c: Conn): Future[string] =
  ## Begin one read, resuming the one a previous `recvWithin` parked rather than
  ## starting a second read on the same socket (which would race it for the bytes).
  if not c.parked.isNil and not c.parked.fut.isNil:
    result = c.parked.fut
    c.parked.fut = nil
    return
  when defined(ssl):
    if not c.ssl.isNil: return sslRead(c)
  plainRead(c, naviReadBufSize)

proc takenBytes*(c: Conn): int =
  ## What the peer has taken of everything sent so far.
  look(c.gate.waits, c.fd.SocketHandle).taken

proc peerBusy*(c: Conn, last: var int): bool =
  ## See `busyPeer`. `last` starts as `takenBytes`.
  busyPeer(last, c.gate.waits, c.fd.SocketHandle, c.gate.busy)

proc recvSome*(c: Conn): Future[string] {.async.} =
  ## One chunk of up to `naviReadBufSize` bytes; "" means the peer closed. Bounded by
  ## `readMs` (the per-read stall timeout) when set; on expiry the pending read is
  ## abandoned and TimeoutError is raised (terminal: the caller tears the connection
  ## down). It does not run while the peer is still taking an upload (see `ReadLimit`).
  ## A read parked by an earlier `recvWithin` is resumed here, so its bytes are delivered
  ## to this caller instead of being lost.
  ##
  ## `sslRead` calls SSL_read on the fd and only parks on WANT_READ, so while the
  ## peer keeps the socket readable every read completes in place and a saturated
  ## download never hands the loop back; `yieldSlice` bounds that run (#462).
  yieldSlice()
  let readFut = c.startRead()
  let parks = not readFut.finished
  if c.readMs > 0 and parks:
    let waits = if c.gate.isNil: nil else: c.gate.waits
    var limit = unsent.startRead(waits, c.fd.SocketHandle, c.readMs)
    while not await withinMs(readFut, limit.waitMs):
      if limit.expired(waits, c.fd.SocketHandle):
        retireFailure(readFut)
        raise newException(response.TimeoutError, readTimeoutMsg(c.readMs))
  result = c.outcome(readFut)
  if parks: sliceRestart()       # the read waited on the loop: a fresh slice

proc recvKept*(c: Conn): Future[string] {.async.} =
  ## `recvSome` without its limit, for a caller that keeps the read over several waits and
  ## puts the limit on those (`readLimit`, `readExpired`).
  yieldSlice()
  let readFut = c.startRead()
  let parks = not readFut.finished
  result = c.outcome(readFut)
  if parks: sliceRestart()

proc readLimit*(c: Conn): ReadLimit = unsent.startRead(c.gate.waits, c.fd.SocketHandle, c.readMs)

proc readExpired*(c: Conn, limit: var ReadLimit): bool =
  limit.expired(c.gate.waits, c.fd.SocketHandle)

proc readMs*(c: Conn): int = c.readMs

proc recvWithin*(c: Conn, ms: int): Future[tuple[timedOut: bool, data: string]] {.async.} =
  ## A bounded read that leaves the connection usable when it expires: waits at most
  ## `ms` for a chunk, otherwise reports `timedOut` with the read PARKED rather than
  ## dropped. The `Expect: 100-continue` gate uses it to wait for the interim response
  ## and then keep reading the same connection, which a plain `recvSome` + read
  ## timeout cannot do (that one is terminal).
  ##
  ## asyncdispatch has no cancellation, so the abandoned `recvSome`/`sslRead` stays
  ## parked on the socket and would swallow the bytes the real response read then
  ## needs. Parking it in `Conn.parked` hands those bytes to the next read instead.
  if ms <= 0: return (true, "")
  yieldSlice()
  let readFut = c.startRead()
  if not await withinMs(readFut, ms):
    # A `close` that landed while we were waiting has already run `discardParked`,
    # so parking here would leave the read unowned on a freed connection and its
    # failure unobserved (the orphaned-stack-trace leak). Retire it instead.
    if c.parked.isNil or (not c.state.isNil and c.state[] == csClosed):
      retireFailure(readFut)
    else:
      c.parked.fut = readFut
    return (true, "")
  return (false, c.outcome(readFut))

proc quiet*(c: Conn): bool {.raises: [].} =
  ## Whether an idle connection is open with nothing waiting to be read, so that the
  ## next response on it can only be the answer to the next request (see `Pool`).
  if not c.isOpen: return false
  if not c.parked.isNil and not c.parked.fut.isNil: return false
  let waiting = readableNow(c.fd.SocketHandle)
  when defined(ssl):
    if not c.readEnd.isNil and c.readEnd.met != tsData: return false
    if not c.ssl.isNil: return tlsQuiet(c.ssl, c.hop, waiting)
  not waiting

proc discardParked(c: Conn) =
  ## Retire a parked read on teardown. Nobody will await it, and an asyncdispatch
  ## future that fails unobserved orphans its injected stack trace at process exit
  ## (a valgrind-visible leak), so observe the outcome from a callback and drop it.
  if c.parked.isNil or c.parked.fut.isNil: return
  let fut = c.parked.fut
  c.parked.fut = nil
  retireFailure(fut)

proc freeConn(c: Conn) =
  ## The raw teardown: free the SSL and close the fd. Callers set/guard the
  ## `state` flag first.
  when defined(ssl):
    if not c.ssl.isNil:
      discard SSL_shutdown(c.ssl)
      SSL_free(c.ssl)      # shuts down and frees the proxy's session (`hop`) as well
  if c.fd != invalidFd: closeFd(c.fd)
  when defined(ssl):
    # A shared ctx is freed with the client's context store, not here; only an
    # unshared one (bare TlsConfig, e.g. interop tests) is destroyed per connection.
    if c.ownsCtx and not c.ctx.isNil: c.ctx.destroyContext()

proc closeSync*(c: Conn) =
  ## Synchronous close, for a destructor that cannot `await` (an abandoned
  ## streaming handle reclaimed by GC). No read is parked on a GC-reclaimed handle,
  ## so freeing directly is safe; `close` handles the read-in-flight case.
  if not c.state.isNil:
    if c.state[] == csClosed: return    # idempotent; stops a double-free
    c.state[] = csClosed
  c.discardParked()
  freeConn(c)

proc close*(c: Conn): Future[void] {.async.} =
  ## Close, safe to call while a `sslRead` is parked (e.g. stopping an SSE stream):
  ## flag the teardown, shut the socket down to wake the parked read, then yield one
  ## tick so the dispatcher delivers that wake (the read observes EOF via the flag)
  ## before we free the fd. Freeing in the same atomic step would lose the wake and
  ## hang the reader on an unregistered fd.
  if not c.state.isNil:
    if c.state[] == csClosed: return
    c.state[] = csClosed
    c.shutdownFd()          # state is already csClosed, so shutdownConn would no-op
    await sleepAsync(0)
  c.discardParked()
  freeConn(c)

proc sleep*(ms: int): Future[void] = sleepAsync(ms)
