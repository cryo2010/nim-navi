## Synchronous transport backend: blocking sockets we own directly.
##
## This does not use std/net's `Socket`/`dial`/`wrapConnectedSocket`. It owns the
## raw socket (std/nativesockets + the platform connect/send/recv), drives the
## TLS handshake and read/write itself (OpenSSL via openssl_ctx), and keeps only
## std/net's `newContext` (the verified TLS context, reached through
## openssl_ctx). `await` is an identity template so the shared engine's
## `await`-shaped body compiles to straight-line blocking code.

import std/[os, strutils, nativesockets, monotimes, times, base64]
import ./api, ./openssl_ctx, ./happyeyeballs, ./tls_store, ./lifetime, ./tunnel, ./timing, ./unsent
import ../core/response  # for navi's TimeoutError
import ../core/socks
when defined(ssl):
  import std/openssl
when defined(posix):
  from std/posix import Sockaddr_un, TSa_Family

export api, tls_store
export lifetime.closeLifetime

type
  BodySink* = proc(data: string) {.closure, raises: [CatchableError].}
    ## Streaming download sink for the sync backend: receives decoded response
    ## body chunks as they arrive. Synchronous (no backpressure needed: a blocking
    ## read only pulls the next chunk once this returns). `data` is navi's native
    ## body type (`string`, an 8-bit-clean byte buffer), so the engine moves each
    ## chunk in with no copy; write it to a stream/file or index it as bytes.

  GatedBodySink* = proc(data: string): bool {.closure, raises: [CatchableError].}
    ## A response sink for `request()` that can stop the download early. Like
    ## `BodySink` it receives decoded body chunks of the FINAL surfaced response, but
    ## returns `bool`: `true` keeps the transfer going, `false` stops it cleanly (the
    ## request returns normally with `res.body == ""` and `res.bodyTruncated == true`).
    ## Only the final response's body is delivered; redirect/retry/digest/thrown-error
    ## bodies never reach it. Sync form (no backpressure needed: a blocking read only
    ## pulls the next chunk once this returns).

when defined(windows):
  import std/winlean
  # winlean exports SOL_SOCKET/TCP_NODELAY but not the timeout options; pull them
  # from winsock2.h the same way, so the values come from the platform headers.
  var
    SO_RCVTIMEO {.importc, header: "winsock2.h".}: cint
    SO_SNDTIMEO {.importc, header: "winsock2.h".}: cint
  proc sysConnect(fd: SocketHandle, sa: ptr SockAddr, sl: SockLen): cint =
    winlean.connect(fd, sa, sl)
  proc sysSend(fd: SocketHandle, buf: pointer, n: int): int =
    winlean.send(fd, cast[cstring](buf), cint(n), 0'i32).int
  proc sysRecv(fd: SocketHandle, buf: pointer, n: int): int =
    winlean.recv(fd, cast[cstring](buf), cint(n), 0'i32).int
  proc setNoDelay(fd: SocketHandle) =
    setSockOptInt(fd, nativesockets.IPPROTO_TCP.int, winlean.TCP_NODELAY.int, 1)
  proc connectInProgress(): bool = osLastError().int32 == WSAEWOULDBLOCK
  const wsaETimedOut = 10060'i32   # WSAETIMEDOUT; winlean carries no binding
  proc lastIoTimedOut(): bool =
    ## Whether the last socket call failed because an armed SO_RCVTIMEO/SO_SNDTIMEO
    ## lapsed. Winsock reports that as WSAETIMEDOUT on a blocking socket (POSIX uses
    ## EAGAIN/EWOULDBLOCK), and a non-blocking one still says WSAEWOULDBLOCK.
    let e = osLastError().int32
    e == WSAEWOULDBLOCK or e == wsaETimedOut
  proc wouldBlock(): bool =
    ## On a non-blocking socket. Not WSAETIMEDOUT, which there means a dead connection.
    osLastError().int32 == WSAEWOULDBLOCK
  proc interrupted(): bool = false     # Winsock calls are not
  proc setIoTimeout(fd: SocketHandle, ms: int) =
    setSockOptInt(fd, SOL_SOCKET.int, SO_RCVTIMEO.int, ms)  # win: DWORD ms
    setSockOptInt(fd, SOL_SOCKET.int, SO_SNDTIMEO.int, ms)
else:
  import std/posix
  proc sysConnect(fd: SocketHandle, sa: ptr SockAddr, sl: SockLen): cint =
    posix.connect(fd, sa, sl)
  proc sysSend(fd: SocketHandle, buf: pointer, n: int): int =
    posix.send(fd, buf, n, 0'i32)
  proc sysRecv(fd: SocketHandle, buf: pointer, n: int): int =
    posix.recv(fd, buf, n, 0'i32)
  proc setNoDelay(fd: SocketHandle) =
    setSockOptInt(fd, posix.IPPROTO_TCP.int, posix.TCP_NODELAY.int, 1)
  proc connectInProgress(): bool = errno == EINPROGRESS
  proc lastIoTimedOut(): bool =
    ## Whether the last socket call failed because an armed SO_RCVTIMEO/SO_SNDTIMEO
    ## lapsed: a receive/send timeout surfaces as would-block on POSIX.
    errno == EAGAIN or errno == EWOULDBLOCK
  proc wouldBlock(): bool = errno == EAGAIN or errno == EWOULDBLOCK
  proc interrupted(): bool = errno == EINTR
  proc setIoTimeout(fd: SocketHandle, ms: int) =
    var tv = Timeval(tv_sec: posix.Time(ms div 1000),
                     tv_usec: Suseconds((ms mod 1000) * 1000))
    discard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, addr tv, SockLen(sizeof tv))
    discard setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, addr tv, SockLen(sizeof tv))

# --- readiness waits ----------------------------------------------------
# poll(2) on POSIX, WSAPoll on Windows; never select(2). select FD_SETs the raw
# descriptor into a fixed 1024-bit fd_set with no range check, so a socket that
# landed above FD_SETSIZE -- routine in a process already holding ~1024
# descriptors under a raised RLIMIT_NOFILE -- aborts the process on fortified
# builds, smashes the stack otherwise, or fails with EINVAL. And because every
# call site only tested `> 0`, that -1 was indistinguishable from an expiry and
# turned a ready connection into a bogus read/connect timeout (issue #429).
# poll takes the descriptor as a plain int, so it has no such ceiling, and a
# genuine failure raises here instead of being swallowed as a timeout.

when defined(windows):
  # winlean carries no WSAPoll binding, so declare it against ws2_32 the way
  # winlean declares the rest of Winsock (Vista and later export it).
  type
    PollFd {.pure, final.} = object
      fd: SocketHandle
      events: cshort
      revents: cshort
  const
    pollRead = cshort(0x0100)   # POLLRDNORM; WSAPoll's POLLIN is RDNORM|RDBAND
    pollWrite = cshort(0x0010)  # POLLWRNORM
    pollFail = cshort(0x0001) or cshort(0x0002) or cshort(0x0004)  # ERR|HUP|NVAL
  proc wsaPoll(fds: ptr PollFd, nfds: culong, timeout: cint): cint {.
    stdcall, importc: "WSAPoll", dynlib: "ws2_32.dll".}
else:
  type PollFd = TPollfd
  # The POLL* symbols are plain consts on Linux but importc'd vars on the BSDs
  # and macOS, so these are templates rather than consts.
  template pollRead: cshort = POLLIN
  template pollWrite: cshort = POLLOUT
  template pollFail: cshort = POLLERR or POLLHUP or POLLNVAL

proc initPollFd(fd: SocketHandle, events: cshort): PollFd {.inline.} =
  when defined(windows): PollFd(fd: fd, events: events, revents: 0)
  else: PollFd(fd: cint(fd), events: events, revents: 0)

proc pollWait(fds: ptr PollFd, n, ms: int): int =
  ## One readiness wait over `n` descriptors: the count that became ready, or 0
  ## when the wait expired. `ms` == 0 returns at once and `ms` < 0 blocks
  ## indefinitely -- the timeout semantics the select-based waits had. A real
  ## failure raises IOError rather than passing for an expiry; EINTR is retried
  ## with whatever is left of the budget. Callers pass a stack `PollFd` (or the
  ## Happy-Eyeballs buffer), so a wait allocates nothing.
  let timeout = if ms < 0: -1 else: ms
  when defined(windows):
    result = wsaPoll(fds, culong(n), cint(timeout)).int
    if result < 0:
      raise newException(IOError,
        "navi: WSAPoll failed: " & osErrorMsg(osLastError()))
  else:
    var left = timeout
    var deadline: MonoTime
    if left > 0: deadline = deadlineAfter(left)
    while true:
      result = posix.poll(fds, Tnfds(n), cint(left)).int
      if result >= 0: return
      if errno != EINTR:
        raise newException(IOError,
          "navi: poll failed: " & osErrorMsg(osLastError()))
      if left == 0: return 0              # interrupted, nothing left to wait
      if left > 0:
        left = remainingMs(deadline)      # retry with the remaining time
        if left <= 0: return 0

proc waitReadable(fd: SocketHandle, ms: int): bool =
  ## True once the socket has data within `ms` ms. A hangup or error counts as
  ## ready, so the read that follows surfaces the real failure rather than a stray
  ## timeout. `ms` < 0 waits indefinitely (see `pollWait`).
  var pfd = initPollFd(fd, pollRead)
  pollWait(addr pfd, 1, ms) > 0

proc waitWritable(fd: SocketHandle, ms: int): bool =
  ## True once the (non-blocking) socket becomes writable within `ms` ms -- i.e.
  ## the async connect finished. A hangup or error counts as finished too: the
  ## caller's SO_ERROR check then reports the real failure, which is what the
  ## select-based wait did.
  var pfd = initPollFd(fd, pollWrite)
  if pollWait(addr pfd, 1, ms) > 0: return true
  when defined(windows):
    # WSAPoll before Windows 10 2004 never signals a failed connect. Ask the
    # socket itself, so a refused connection is still reported as refused.
    if getSockOptInt(fd, SOL_SOCKET.int, SO_ERROR.int) != 0: return true

type
  Conn* = object
    fd: SocketHandle
    protocol*: string   ## ALPN-negotiated protocol ("h2" or "", meaning http/1.1)
    proxyAuth*: string   ## for the requests that this proxy reads itself: see
                        ## `absoluteFormAuth`
    readMs: int         ## per-read stall timeout in ms; 0 blocks indefinitely
    deadline: MonoTime  ## absolute overall deadline; enforced when `bounded`
    bounded: bool       ## whether `deadline` is active (total timeout set)
    when defined(ssl):
      ssl: SslPtr       ## the TLS connection; nil for plain http
      ctx: SslContext   ## the (usually shared) SSL_CTX this connection used
      ownsCtx: bool     ## true only for an unshared ctx `close` must destroy
      slot: SessionSlot ## keeps the resumption link alive for the SSL's lifetime
      hop: SslPtr       ## the https:// proxy's session that `ssl` runs inside, which
                        ## owns it (`newClientSslOver`); nil without one. An http
                        ## target has no session of its own: `ssl` is the proxy's then
      hopSlot: SessionSlot  ## `slot`, for the proxy's session
      uncleanEof: ref bool
                        ## set when the transport ended without a TLS close_notify (a
                        ## RST, a bare FIN, a dead peer). A `ref` so every value copy
                        ## of the Conn observes it, like the async backends' `state`:
                        ## the reader that sees the unclean close and the engine that
                        ## has to reject a read-until-close body are different copies

template await*(x: untyped): untyped = x

proc sleep*(ms: int) = os.sleep(ms)

template guardedAttempt*(client, startReq, resp, attemptMs, cancel,
                         asyncStream, userSink, gate: typed) =
  ## Run one attempt of the retry loop (issue #375). On the sync backend the
  ## per-attempt budget is enforced cooperatively through `startReq.deadlineMs`
  ## (already stamped by the caller), which bounds connect and every read of this
  ## attempt, so there is nothing extra to wrap: just issue the request and follow
  ## its redirects. `attemptMs`/`cancel` are accepted for signature parity with the
  ## async backends, which wrap the attempt in an inner `guard`.
  mixin followRedirects
  discard attemptMs
  followRedirects(client, startReq, resp, asyncStream, userSink, gate)

# --- the establishment budget -------------------------------------------
# The async backends bound establishment -- TCP connect, the proxy handshake AND
# the TLS handshake -- with a single `withTimeout` around their `establish()`, so
# `timeouts.connect` is a wall-clock bound on the whole phase. The sync backend
# has no such wrapper: its blocking I/O is bounded by SO_RCVTIMEO, which is a
# PER-SYSCALL timeout that restarts on every byte that arrives. Each step used to
# be armed with the FULL budget, so a proxy trickling one byte just inside every
# window could hold `connect` open for (reads x budget) of wall clock -- up to
# 16384 reads before the CONNECT head cap fires (issue #452). Every step below
# therefore takes what is LEFT of one budget started at the top of `connect`.

type
  EstablishBudget = object
    ms: int             ## the budget as configured; 0 = unbounded
    deadline: MonoTime  ## absolute expiry; meaningful only when `ms` > 0

  TunnelSock = object
    ## The connection handle the shared tunnel drivers (backend/tunnel) see on this
    ## backend: the raw socket plus the budget, so every frame they read is armed
    ## with the time that is actually left rather than a fresh full window.
    fd: SocketHandle
    budget: EstablishBudget
    when defined(ssl):
      ssl: SslPtr       ## the session with an https:// proxy; nil for a cleartext one

proc startBudget(ms: int): EstablishBudget =
  ## Open an establishment budget of `ms` ms (<= 0 means unbounded).
  result.ms = ms
  if ms > 0: result.deadline = deadlineAfter(ms)

proc leftMs(b: EstablishBudget): int =
  ## What is left of the budget. 0 means "unbounded" (no budget was set); a budget
  ## that has run out raises navi's connect `TimeoutError` rather than returning 0,
  ## so no caller can mistake exhaustion for "block forever".
  if b.ms <= 0: return 0
  result = remainingMs(b.deadline)
  if result <= 0:
    raise newException(response.TimeoutError, connectTimeoutMsg(b.ms))

proc budgetExpired(s: TunnelSock) {.noreturn.} =
  ## An armed SO_RCVTIMEO/SO_SNDTIMEO lapsed: that is the connect budget, spent.
  raise newException(response.TimeoutError, connectTimeoutMsg(s.budget.ms))

proc arm(s: TunnelSock): int {.discardable.} =
  ## Re-arm the socket timeouts with the REMAINING budget, just before one blocking
  ## syscall; raises the connect timeout once nothing is left.
  result = s.budget.leftMs()
  if result > 0: setIoTimeout(s.fd, result)

when defined(ssl):
  proc handshakeWait(budget: EstablishBudget): TlsWait
  proc tlsTransfer(s: TunnelSock, buf: pointer, n: int, write: bool): int =
    ## One SSL_write (all of `n`) or SSL_read (up to `n`; 0 is the end of the stream)
    ## on the session with an https:// proxy. Bounded like the handshake: non-blocking,
    ## with every would-block charged to what is left of the establishment budget. An
    ## armed SO_RCVTIMEO would restart for each part of a record a proxy trickles.
    let wait = handshakeWait(s.budget)
    if not wait.isNil: s.fd.setBlocking(false)
    defer:
      if not wait.isNil: s.fd.setBlocking(true)
    while true:
      ErrClearError()   # see `sslReadSome`: SSL_get_error needs an empty error queue
      let r = if write: SSL_write(s.ssl, cast[cstring](buf), n)
              else: SSL_read(s.ssl, buf, n)
      if r > 0: return r.int
      let err = SSL_get_error(s.ssl, r.cint)
      case err
      of SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE:
        if not wait.isNil: discard wait(s.fd, err == SSL_ERROR_WANT_WRITE)
      else:
        if write: raise newException(IOError, "navi: write to the proxy failed")
        return 0        # closed or broken: the CONNECT reply never arrived either way

# Byte-I/O primitives the shared tunnel drivers (backend/tunnel) mix in. `await`
# is the identity template above, so the drivers' `await sockWrite(...)` etc run
# these synchronously.
proc sockWrite(s: TunnelSock, data: string) =
  var off = 0
  when defined(ssl):
    if not s.ssl.isNil:
      while off < data.len:
        off += s.tlsTransfer(unsafeAddr data[off], data.len - off, write = true)
      return
  while off < data.len:
    s.arm()
    let n = sysSend(s.fd, unsafeAddr data[off], data.len - off)
    if n <= 0:
      if n < 0 and lastIoTimedOut(): s.budgetExpired()
      raise newException(IOError, "navi: socket write failed")
    off += n

proc sockReadExactly(s: TunnelSock, n: int): string =
  ## Read exactly `n` bytes or raise; SOCKS5 replies are fixed-size frames.
  var buf = newString(n)      # not `result`: see `recvSome`
  var off = 0
  while off < n:
    s.arm()
    let r = sysRecv(s.fd, addr buf[off], n - off)
    if r <= 0:
      if r < 0 and lastIoTimedOut(): s.budgetExpired()
      raise newException(IOError, "navi: SOCKS5 proxy closed the connection")
    off += r
  buf

proc sockReadSome(s: TunnelSock, max: int): string =
  ## One read of up to `max` bytes; returns "" at EOF. The CONNECT driver loops
  ## on this until the reply head is terminated, so a short read is expected -- and
  ## why the budget has to be re-armed here rather than once around the loop.
  var buf = newString(max)    # not `result`: see `recvSome`
  when defined(ssl):
    if not s.ssl.isNil:
      buf.setLen(s.tlsTransfer(addr buf[0], max, write = false))
      return buf
  s.arm()
  let n = sysRecv(s.fd, addr buf[0], max)
  if n < 0 and lastIoTimedOut(): s.budgetExpired()
  buf.setLen(system.max(n, 0))
  buf

proc proxyConnect(s: TunnelSock, host: string, port: int, user, pass: string) =
  proxyConnectDriver(s, host, port, user, pass)

proc socksConnect(s: TunnelSock, host: string, port: int, user, pass: string) =
  socksConnectDriver(s, host, port, user, pass)

when defined(ssl):
  proc handshakeWait(budget: EstablishBudget): TlsWait =
    ## The readiness wait `startClientTls` drives a bounded handshake with: it spends
    ## what is left of the establishment budget on one poll, and `leftMs` raises the
    ## connect timeout once that is nothing. `nil` for an unbounded budget, which
    ## keeps the plain blocking handshake (and its blocking socket) untouched.
    ##
    ## An expiry of the poll itself raises the same `TimeoutError` rather than
    ## returning false: a false verdict reaches the caller as `startClientTls`'s
    ## generic `ValueError("TLS handshake timed out for ...")`, which the
    ## `Timeouts.connect` contract ("TCP connect + TLS handshake") says must be a
    ## TimeoutError, and which `connectAcross` would answer by dropping the address
    ## and re-racing the rest of the pool (issue #442).
    if budget.ms <= 0: return nil
    result = proc(fd: SocketHandle, forWrite: bool): bool =
      let ms = budget.leftMs()      # raises once the budget is spent
      result = if forWrite: waitWritable(fd, ms) else: waitReadable(fd, ms)
      if not result:
        raise newException(response.TimeoutError, connectTimeoutMsg(budget.ms))

# --- Happy Eyeballs (RFC 8305) -----------------------------------------
# `heAttemptDelayMs`, `interleaveFamilies`, and `resolveAddrs` are shared with the
# async backends in ./happyeyeballs; `happyConnect` below is the sync racer.

proc unixConnect(path: string, connectMs = 0): SocketHandle =
  ## Connect a blocking AF_UNIX/SOCK_STREAM socket to `path`, honoring `connectMs`
  ## (non-blocking connect + poll) exactly as `tcpConnect` does for TCP.
  when not defined(posix):
    raise newException(ValueError,
      "navi: Unix domain sockets are only supported on POSIX")
  else:
    var sa: Sockaddr_un
    if path.len >= sizeof(sa.sun_path):
      raise newException(ValueError,
        "navi: Unix socket path exceeds " & $(sizeof(sa.sun_path) - 1) &
        " bytes: " & path)
    sa.sun_family = TSa_Family(toInt(nativesockets.AF_UNIX))
    for i in 0 ..< path.len: sa.sun_path[i] = path[i]
    let fd = createNativeSocket(nativesockets.AF_UNIX, nativesockets.SOCK_STREAM,
                                nativesockets.IPPROTO_IP)  # protocol 0
    if fd == osInvalidSocket:
      raise newException(IOError, "navi: could not create a Unix socket")
    let sap = cast[ptr SockAddr](addr sa)
    let sl = SockLen(sizeof(sa))
    if connectMs <= 0:
      if sysConnect(fd, sap, sl) == 0'i32: return fd
      let e = osErrorMsg(osLastError()); close(fd)
      raise newException(IOError,
        "navi: could not connect to Unix socket " & path & ": " & e)
    fd.setBlocking(false)
    if sysConnect(fd, sap, sl) == 0'i32:
      fd.setBlocking(true); return fd
    elif not connectInProgress():
      let e = osErrorMsg(osLastError()); close(fd)
      raise newException(IOError,
        "navi: could not connect to Unix socket " & path & ": " & e)
    elif not waitWritable(fd, connectMs):
      close(fd)
      raise newException(response.TimeoutError,
        "navi: Unix socket connect timed out after " & $connectMs & " ms")
    elif getSockOptInt(fd, SOL_SOCKET.int, SO_ERROR.int) != 0:
      close(fd)
      raise newException(IOError, "navi: connection refused on Unix socket " & path)
    else:
      fd.setBlocking(true); return fd

proc happyConnect(ips: seq[string], port: int,
                  connectMs = 0): (SocketHandle, int) =
  ## Happy Eyeballs: start non-blocking TCP connects to `ips` in order, staggered
  ## by ~250ms, and return the (fd, index) of the first to complete -- so a slow or
  ## blackholed address does not stall the others. Losing attempts are closed.
  ## `connectMs` > 0 bounds the whole race. Raises `TimeoutError` / `IOError`.
  var
    inflight: seq[tuple[fd: SocketHandle, idx: int]]
    pfds: seq[PollFd]
    nextIdx = 0
    lastStart: MonoTime
    began = false
    lastErr = "no address"
    timedOut = false
  let start = getMonoTime()

  proc begin() =
    let ip = ips[nextIdx]
    var ai = getAddrInfo(ip, Port(port), AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP)
    defer: freeAddrInfo(ai)   # freed even if setNoDelay/setBlocking raises
    let fd = createNativeSocket(ai.ai_family, ai.ai_socktype, ai.ai_protocol)
    if fd != osInvalidSocket:
      setNoDelay(fd); fd.setBlocking(false)
      if sysConnect(fd, ai.ai_addr, SockLen(ai.ai_addrlen)) == 0'i32 or connectInProgress():
        inflight.add (fd, nextIdx)       # completes now or is in progress
      else:
        lastErr = osErrorMsg(osLastError()); close(fd)
    inc nextIdx
    lastStart = getMonoTime()
    began = true

  while true:
    # Start the next attempt: the first at once; the rest when nothing is in flight
    # or the stagger window has elapsed.
    if nextIdx < ips.len and
       (not began or inflight.len == 0 or
        (getMonoTime() - lastStart).inMilliseconds >= heAttemptDelayMs):
      begin()
      continue
    if inflight.len == 0: break          # nothing pending and nothing left to start
    var waitMs = heAttemptDelayMs
    if connectMs > 0:
      let remaining = remainingMs(start + initDuration(milliseconds = connectMs))
      if remaining <= 0: timedOut = true; break
      waitMs = min(waitMs, remaining)
    pfds.setLen(inflight.len)            # reused across rounds: no per-round alloc
    for i, e in inflight: pfds[i] = initPollFd(e.fd, pollWrite)
    if pollWait(addr pfds[0], inflight.len, waitMs) > 0:
      var i = 0
      while i < inflight.len:
        # Writable, hung up or errored: either way that attempt finished, and
        # SO_ERROR says whether it finished well.
        if (pfds[i].revents and (pollWrite or pollFail)) == 0:
          inc i
          continue
        let ready = inflight[i].fd
        if getSockOptInt(ready, SOL_SOCKET.int, SO_ERROR.int) == 0:
          ready.setBlocking(true)
          let idx = inflight[i].idx
          for j, e in inflight:
            if j != i: close(e.fd)        # cancel the losing attempts
          return (ready, idx)
        lastErr = "connection refused"
        close(ready)
        inflight.delete(i)
        pfds.delete(i)                    # keep the two in step
  for e in inflight: close(e.fd)
  if timedOut:
    raise newException(response.TimeoutError, connectTimeoutMsg(connectMs))
  raise newException(IOError, "navi: could not connect: " & lastErr)

when defined(ssl):
  proc connectAcross*(ctx: SslContext, ips: openArray[string], sni: string,
                      port: int, verify: bool, slot: SessionSlot = nil,
                      connectMs = 0): Conn =
    ## Happy-Eyeballs TCP connect across `ips` (raced, staggered), then a TLS
    ## handshake on the winner; the connection uses each IP while SNI and
    ## verification use `sni`. On a *handshake* failure the winning address is
    ## dropped and the remaining addresses are re-raced, so a partially-broken CDN
    ## pool still connects. `connectMs` > 0 is ONE wall-clock budget over the whole
    ## thing -- every race and handshake takes what is left of it, so re-racing a
    ## broken pool cannot multiply the bound (issue #452).
    ## `ctx`/`slot` are set on the returned Conn by the caller. Exported for the
    ## interop tests; navi reaches it through `connect`.
    result.fd = osInvalidSocket
    if ips.len == 0:
      raise newException(IOError, "navi: could not resolve " & sni)
    let budget = startBudget(connectMs)
    var pool = @ips
    var lastErr: ref CatchableError
    while pool.len > 0:
      var fd: SocketHandle
      var idx: int
      try:
        (fd, idx) = happyConnect(pool, port, budget.leftMs())
      except response.TimeoutError:
        raise                       # the budget is spent, whatever failed before
      except CatchableError:
        # Nothing connected. An address that did answer and then failed says more
        # than the ones that never did.
        if lastErr.isNil: raise
        raise lastErr
      try:
        # A bounded handshake is driven non-blocking against the remaining budget,
        # so it needs no socket timeout; an unbounded one keeps the blocking path.
        result.ssl = startClientTls(ctx, fd, sni, verify, slot, handshakeWait(budget))
        result.fd = fd
        result.slot = slot
        result.protocol = negotiatedProtocol(result.ssl)
        return
      except response.TimeoutError:
        # The establishment budget is spent (or lapsed inside the handshake): another
        # address cannot be tried within it, and re-racing here would have to wait for
        # `leftMs` to raise on the next round anyway (issue #442).
        close(fd)
        raise
      except CatchableError as e:
        close(fd); lastErr.keepFailure(e)
        pool.delete(idx)   # TLS failed on this address; re-race the rest
    raise lastErr

proc dropAttempt(c: var Conn) =
  ## Release what a connection attempt holds: the sessions, an UNSHARED SSL_CTX (a
  ## shared one belongs to the client's store) and the socket.
  when defined(ssl):
    freeFailedSsl(c.ssl, c.hop)
    c.ssl = nil
    c.hop = nil
    if c.ownsCtx and not c.ctx.isNil: c.ctx.destroyContext()
    c.ctx = nil
    c.ownsCtx = false
  if c.fd != osInvalidSocket: close(c.fd)
  c.fd = osInvalidSocket

proc establishVia(c: var Conn, host: string, port: int, tls: bool, cfg: TlsConfig,
                  proxy: ProxyTarget, alpn: seq[string], budget: EstablishBudget) =
  ## Everything between a TCP connection to `proxy` (`c.fd`) and one that is ready for
  ## the first request to `host:port`. On failure the caller runs `dropAttempt`.
  var tunnel = TunnelSock(fd: c.fd, budget: budget)
  if proxy.tls:
    when defined(ssl):
      # Verified before the first byte of the CONNECT, the credentials or the request
      # is written (#483).
      let (ctx, owned) = obtainProxyContext(cfg)
      # The SSL holds its own reference, so an unshared context can go at once.
      defer:
        if owned: ctx.destroyContext()
      c.hopSlot = proxyResumeSlot(cfg, proxy.host, proxy.port)
      try:
        c.ssl = startClientTls(ctx, c.fd, proxy.host, true, c.hopSlot,
                               handshakeWait(budget))
      except response.TimeoutError:
        raise
      except CatchableError as e:
        blameProxy(e)
        raise
      tunnel.ssl = c.ssl
    else:
      raise newException(ValueError, "navi: an https:// proxy requires -d:ssl")
  # The tunnel drivers arm the socket timeouts themselves, per read, with what is
  # left of `budget`: a blanket SO_RCVTIMEO here would only bound each recv, which
  # a trickling proxy defeats by answering just inside every window (issue #452).
  #
  # SOCKS5 tunnels every target; an HTTP proxy tunnels https (CONNECT) and relays
  # http via an absolute-URI request (no tunnel needed here).
  if proxy.kind == pkSocks5:
    socksConnect(tunnel, host, port, proxy.user, proxy.pass)
  elif proxy.usesConnect(tls):
    proxyConnect(tunnel, host, port, proxy.user, proxy.pass)
  if tls:
    when defined(ssl):
      (c.ctx, c.ownsCtx) = obtainContext(cfg.contextStore, cfg, alpn)
      c.slot = resumeSlot(cfg, host & ":" & $port)
      if c.ssl.isNil:
        c.ssl = startClientTls(c.ctx, c.fd, host, cfg.wantsVerify, c.slot,
                               handshakeWait(budget))
      else:
        let hop = move(c.ssl)       # `newClientSslOver` owns it from here on
        c.ssl = nil
        c.ssl = newClientSslOver(c.ctx, hop, host, cfg.wantsVerify, c.slot)
        c.hop = hop
        driveClientTls(c.ssl, c.fd, host, cfg.wantsVerify, handshakeWait(budget))
        verifyPeer(c.ssl, host, cfg.wantsVerify, c.slot)
      c.protocol = negotiatedProtocol(c.ssl)
    else:
      raise newException(ValueError, "navi: https requires compiling with -d:ssl")

proc connect*(host: string, port: int, tls: bool, cfg: TlsConfig,
              proxy: ProxyTarget, alpn: seq[string] = @[],
              connectMs = 0, readMs = 0, totalMs = 0): Conn =
  ## Connect to `host:port` (IPv4 or IPv6), upgrading to TLS for https. Through a
  ## proxy, https targets get a CONNECT tunnel and http targets connect directly
  ## to the proxy (the engine sends an absolute-URI); an https:// proxy is itself
  ## spoken to over TLS. `connectMs` bounds TCP
  ## connect + TLS handshake; `readMs` is the per-read stall limit; `totalMs` is
  ## the overall (per-attempt) deadline. TLS requires `-d:ssl`.
  requireOpen(cfg.contextStore)
  # A total deadline also caps establishment when no explicit connect limit is set.
  let establishMs = establishMs(connectMs, totalMs)
  # ONE wall-clock budget for the whole phase -- TCP connect, the proxy handshake
  # and the TLS handshake all spend from it, matching the async backends' single
  # `withTimeout` around `establish` (issue #452).
  let budget = startBudget(establishMs)
  result.fd = osInvalidSocket
  result.readMs = readMs
  result.proxyAuth = proxy.absoluteFormAuth(tls)
  if totalMs > 0:
    result.deadline = deadlineAfter(totalMs)
    result.bounded = true
  # Release the socket and TLS context if we don't finish connecting -- a failed
  # proxy CONNECT or TLS handshake would otherwise leak the fd (and an unshared
  # SSL_CTX, which has no destructor).
  var established = false
  defer:
    if not established: result.dropAttempt()
  if proxy.kind == pkUnix:
    result.fd = unixConnect(proxy.host, budget.leftMs())
    if tls:
      when defined(ssl):
        (result.ctx, result.ownsCtx) = obtainContext(cfg.contextStore, cfg, alpn)
        result.slot = resumeSlot(cfg, host & ":" & $port)
        result.ssl = startClientTls(result.ctx, result.fd, host, cfg.wantsVerify,
                                    result.slot, handshakeWait(budget))
        result.protocol = negotiatedProtocol(result.ssl)
      else:
        raise newException(ValueError, "navi: https requires compiling with -d:ssl")
  elif proxy.isSet:
    # The same address fallback as a direct connection (`connectAcross`): race the
    # proxy's addresses, and drop one whose handshake or tunnel failed.
    var pool = resolveAddrs(proxy.host, proxy.port)
    if pool.len == 0:
      raise newException(IOError, "navi: could not resolve " & proxy.host)
    var lastErr: ref CatchableError
    while true:
      if pool.len == 0: raise lastErr
      var idx: int
      try:
        (result.fd, idx) = happyConnect(pool, proxy.port, budget.leftMs())
      except response.TimeoutError:
        raise                       # the budget is spent, whatever failed before
      except CatchableError:
        if lastErr.isNil: raise     # else an address that did answer says more
        raise lastErr
      try:
        result.establishVia(host, port, tls, cfg, proxy, alpn, budget)
        break
      except response.TimeoutError:
        raise                       # no time left for another address
      except CatchableError as e:
        result.dropAttempt()
        pool.delete(idx)
        lastErr.keepFailure(e)
  elif tls:
    when defined(ssl):
      let (ctx, owned) = obtainContext(cfg.contextStore, cfg, alpn)
      let slot = resumeSlot(cfg, host & ":" & $port)
      let dl = result.deadline
      let bd = result.bounded
      # Handshake-aware fallback across the resolved addresses (see connectAcross).
      # connectAcross returns a fresh Conn, so `result.ctx` is nil until we set it
      # below; free `ctx` here (only if we own it) on failure, before `result` is
      # assigned (the connect-cleanup defer cannot see it yet).
      try:
        result = connectAcross(ctx, resolveAddrs(host, port), host, port,
                               cfg.wantsVerify, slot, budget.leftMs())
      except CatchableError:
        if owned: ctx.destroyContext()
        raise
      result.ctx = ctx
      result.ownsCtx = owned
      result.readMs = readMs
      result.deadline = dl
      result.bounded = bd
    else:
      raise newException(ValueError, "navi: https requires compiling with -d:ssl")
  else:
    result.fd = happyConnect(resolveAddrs(host, port), port, budget.leftMs())[0]
  when defined(ssl):
    # SPKI pinning + the user's verify callback (no-op unless configured). Runs
    # before `established`, so a rejection cleans up the fd/SSL via the defer.
    if tls:
      # `result.slot` is set by every TLS branch above, so a rejection here also
      # evicts this peer's cached session and blocks a late ticket (issue #440).
      postHandshakeVerify(result.ssl, host, cfg, result.slot)
    if not result.ssl.isNil:   # an http target too, when the proxy is spoken to over TLS
      # One cell per TLS connection, allocated here (never on a read path): the
      # close_notify verdict `closedCleanly` reports (issue #426).
      result.uncleanEof = new(bool)
  # From here on the socket never blocks: every read and write waits in a poll, which
  # is what lets a deadline cover it.
  result.fd.setBlocking(false)
  established = true

proc armDeadline*(c: var Conn, totalMs: int) =
  ## Give what follows on this connection a fresh overall deadline of `totalMs`, or
  ## none (0).
  c.bounded = totalMs > 0
  if c.bounded:
    c.deadline = deadlineAfter(totalMs)

proc rearm*(c: var Conn, readMs = 0, totalMs = 0) =
  ## Re-apply the current config's read timeout and per-attempt total deadline to a
  ## connection taken from the idle pool, so a reused connection honors navi's live-
  ## config contract (`client.config.timeouts.*` read live per request) rather than
  ## carrying the values it was opened with (issue #360). `readMs` bounds each read
  ## and each wait to write; `totalMs` arms a fresh absolute deadline (0 = unbounded,
  ## clearing any prior one).
  c.readMs = readMs
  c.armDeadline(totalMs)

proc waitReadable(c: Conn, ms: int): bool =
  ## True when the socket has data ready within `ms`. Checks OpenSSL's decrypted
  ## buffer first: `poll` sees the raw fd, so bytes SSL already drained off it
  ## and buffered would otherwise be missed (on either layer: the proxy's may hold
  ## records of the target's that the target's has not asked for yet). A hangup or
  ## error reads as ready, so the recv that follows surfaces the real error instead of
  ## a stray timeout.
  when defined(ssl):
    if not c.ssl.isNil and SSL_pending(c.ssl) > 0:
      return true
    if not c.hop.isNil and SSL_pending(c.hop) > 0:
      return true
  var pfd = initPollFd(c.fd, pollRead)
  pollWait(addr pfd, 1, ms) > 0

proc dataWaiting*(c: Conn, ms: int): bool =
  ## True when the socket has data ready within `ms` (the WebSocket keepalive poll
  ## reads only once this says so, so it never blocks past the interval). Also sees
  ## bytes already buffered inside OpenSSL, which a raw `select` would miss.
  c.waitReadable(ms)

proc closedCleanly*(c: Conn): bool =
  ## Whether the end of this connection was authenticated. True until a TLS read
  ## sees the transport die without a close_notify, and always true for plain http,
  ## which has no close_notify to look for. The engine consults it before accepting
  ## a body that is delimited by the close itself (issue #426).
  when defined(ssl):
    if not c.uncleanEof.isNil: return not c.uncleanEof[]
  true

proc readBudgetMs(c: Conn): int =
  ## The wait budget for one read: the per-read stall limit capped by the time left
  ## to the overall deadline. Raises navi's TimeoutError up front when the total
  ## deadline has already lapsed. A result of 0 means "block indefinitely" (no read
  ## timeout and no total deadline armed).
  result = c.readMs
  if c.bounded:
    let remaining = remainingMs(c.deadline)
    if remaining <= 0:
      raise newException(response.TimeoutError, "navi: request timed out")
    result = if result <= 0: remaining else: min(result, remaining)

proc readTimedOut(c: Conn) {.noreturn.} =
  ## The read budget lapsed. Prefer the total-deadline wording when it is the one
  ## that expired, else the per-read stall wording -- matching the pre-fix messages.
  if c.bounded and remainingMs(c.deadline) <= 0:
    raise newException(response.TimeoutError, "navi: request timed out")
  raise newException(response.TimeoutError, "navi: read timed out")

proc startLimit(c: Conn): ReadLimit {.inline.} =
  if c.readMs > 0: result = startRead(nil, c.fd, c.readMs)

proc withinDeadline(c: Conn, ms: int): int =
  ## A wait of `ms` (-1: any time), cut to what is left of the overall deadline. Raises
  ## navi's TimeoutError if that has lapsed.
  if not c.bounded: return ms
  let left = remainingMs(c.deadline)
  if left <= 0: c.readTimedOut()
  if ms < 0: left else: min(ms, left)

proc awaitData(c: Conn, limit: var ReadLimit, forWrite = false) =
  ## Wait until a read that would block can go on (`forWrite`: once the TLS layer has
  ## written something), or raise navi's TimeoutError. The per-read limit bounds the
  ## whole read, however many waits that takes, but it does not run while the peer is
  ## still taking an upload (see `ReadLimit`). The overall deadline ends the wait
  ## whatever the peer does.
  while true:
    var ms = -1
    if c.readMs > 0:
      if limit.due and limit.expired(nil, c.fd): c.readTimedOut()
      ms = limit.waitMs
    ms = c.withinDeadline(ms)
    if (if forWrite: waitWritable(c.fd, ms) else: waitReadable(c.fd, ms)): return

proc awaitSend(c: Conn, forRead = false) =
  ## Wait until a write that would block can go on (`forRead`: the TLS layer has to
  ## read something first). A peer that takes nothing for the whole read limit has
  ## stalled, just as one that sends nothing; the total deadline ends the wait however
  ## slowly the peer still reads.
  when defined(ssl):
    # If this raises, the record under way can never be finished, so `close` must not
    # try to add a close_notify behind it.
    if not c.ssl.isNil: SSL_set_quiet_shutdown(c.ssl, 1)
  var limit = startSend(nil, c.fd, c.readMs)
  while true:
    let ms = c.withinDeadline(limit.waitMs)
    if (if forRead: waitReadable(c.fd, ms) else: waitWritable(c.fd, ms)): break
    if limit.stalled(nil, c.fd):
      raise newException(response.TimeoutError, writeTimeoutMsg(c.readMs))
  when defined(ssl):
    if not c.ssl.isNil: SSL_set_quiet_shutdown(c.ssl, 0)

proc sendAll*(c: Conn, data: string) =
  ## Write all of `data`, bounded by the read limit and the overall deadline (see
  ## `awaitSend`). A write that raises may have sent part of it: the connection is
  ## then good for nothing but `close`.
  if data.len == 0: return
  discard c.readBudgetMs()        # a slow producer can outlast the deadline by itself
  var off = 0
  when defined(ssl):
    if not c.ssl.isNil:
      while off < data.len:
        ErrClearError()   # see `sslReadSome`: SSL_get_error needs an empty error queue
        # A retry has to repeat the same buffer and length, which it does: `off` only
        # moves once SSL_write has taken everything it was given.
        let n = SSL_write(c.ssl, cast[cstring](unsafeAddr data[off]),
                          sendLen(data.len - off)).int
        if n > 0:
          off += n
          continue
        case SSL_get_error(c.ssl, n.cint)
        of SSL_ERROR_WANT_WRITE: c.awaitSend()
        of SSL_ERROR_WANT_READ: c.awaitSend(forRead = true)
        else: raise newException(IOError, "navi: SSL_write failed")
      return
  while off < data.len:
    let n = sysSend(c.fd, unsafeAddr data[off], sendLen(data.len - off))
    if n > 0: off += n
    elif n < 0 and wouldBlock(): c.awaitSend()
    elif n < 0 and interrupted(): discard
    else: raise newException(IOError, "navi: socket write failed")

when defined(ssl):
  proc markUncleanEof(c: Conn) {.inline.} =
    ## Remember that the TLS stream ended without a close_notify. Writes through the
    ## shared cell, so the flag survives the Conn being passed by value.
    if not c.uncleanEof.isNil: c.uncleanEof[] = true

  const
    sslWantsRead = -1
    sslWantsWrite = -2

  proc sslTryRead(c: Conn, buf: var string): int =
    ## One SSL_read: the byte count (>0), 0 for the end of the stream (see
    ## `closedCleanly`), or what it has to wait for. Raises IOError on a protocol error.
    # OpenSSL's error queue is per THREAD, not per SSL, and `SSL_get_error` is
    # documented to be reliable only when that queue was empty before the I/O call:
    # a stale entry (another pooled connection's teardown, a failed handshake)
    # otherwise reports SSL_ERROR_SSL for what is really a would-block and fails a
    # healthy read. Clear it before every SSL_* call.
    ErrClearError()
    let n = SSL_read(c.ssl, addr buf[0], buf.len).int
    if n > 0: return n
    let err = SSL_get_error(c.ssl, n.cint)
    if err != SSL_ERROR_ZERO_RETURN and hopEnded(c.hop):
      c.markUncleanEof()
      return 0
    case err
    of SSL_ERROR_ZERO_RETURN: 0            # peer sent close_notify: clean EOF
    of SSL_ERROR_WANT_READ: sslWantsRead
    of SSL_ERROR_WANT_WRITE: sslWantsWrite
    of SSL_ERROR_SSL: raise newException(IOError, "navi: TLS read failed")
    else:
      # The transport ended or failed. Reported as a close, so an EOF before any
      # response keeps being classified as a keep-alive race and replayed, but it
      # is NOT a close_notify: record that so the engine can reject a
      # read-until-close body that ends here (issue #426).
      c.markUncleanEof()
      0

  proc sslReadSome(c: Conn, buf: var string): int =
    ## One SSL_read of up to `buf.len` bytes, bounded by the read budget. Returns the
    ## byte count (>0), or 0 for a clean peer EOF; raises navi's TimeoutError when the
    ## budget lapses and IOError on a genuine transport/protocol error.
    ##
    ## Why this is not a single `waitReadable` + `SSL_read`: `poll` sees the raw fd,
    ## so it reports "readable" as soon as ANY bytes land -- including a TLS 1.3
    ## NewSessionTicket or a partial record that carries no application data. On a
    ## blocking socket SSL_read then parks in `recv` for the rest, forever when the
    ## server has nothing more to say (issue #386), and an SO_RCVTIMEO around it only
    ## bounds each recv: a peer trickling one record byte by byte restarts it 16384
    ## times. So the socket never blocks, and a bounded read spends every would-block
    ## in a poll for what is LEFT of one limit (`awaitData`), which is therefore a bound
    ## on the whole read (issue #442), on both layers when the connection runs inside an
    ## https:// proxy's session.
    discard c.readBudgetMs()          # raises if the total deadline already lapsed
    var limit = c.startLimit()
    while true:
      result = c.sslTryRead(buf)
      if result >= 0: return
      c.awaitData(limit, forWrite = result == sslWantsWrite)

proc recvSome*(c: Conn): string =
  ## One chunk of up to `naviReadBufSize` bytes; "" means the peer closed. Waits up to
  ## the read stall limit -- capped by the time left to the overall deadline -- then
  ## reads what is available in a single read (no fill-the-buffer loop). Raises navi's
  ## TimeoutError on a per-read stall or an expired total deadline.
  # Not `result`: Nim never frees a string that a proc has put there before it raises,
  # so every timeout would lose the buffer.
  var buf = newStringUninit(naviReadBufSize)   # overwritten by the read then setLen(n): no zero-fill
  var n: int
  when defined(ssl):
    if not c.ssl.isNil:
      n = sslReadSome(c, buf)
      buf.setLen(max(n, 0))
      return buf
  discard c.readBudgetMs()          # raises if the total deadline already lapsed
  var limit = c.startLimit()
  while true:
    n = sysRecv(c.fd, addr buf[0], buf.len)
    if n >= 0: break
    if wouldBlock():
      c.awaitData(limit)
    elif not interrupted():
      n = 0                         # a reset reads as the end, like a close
      break
  buf.setLen(n)
  buf

# --- full duplex: writing and reading without waiting for either ----------------
# For a request body sent while the response is read (`stream()` with a body): one
# thread serves both directions, so neither call may block on its own.

proc trySend*(c: Conn, data: string, off: int): int =
  ## Write as much of `data[off..^1]` as goes out without waiting, 64 KiB or one TLS
  ## record at most: the count written, 0 when the socket takes nothing now. Raises IOError
  ## when the connection is gone. After a 0 the next write must offer the same bytes again
  ## (more may follow them, and the string may have moved).
  let left = data.len - off
  if left <= 0: return 0
  when defined(ssl):
    if not c.ssl.isNil:
      discard SSL_ctrl(c.ssl, SSL_CTRL_MODE.cint, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER, nil)
      ErrClearError()
      let n = SSL_write(c.ssl, cast[cstring](unsafeAddr data[off]), min(left, 16 * 1024)).int
      # A record of which only a part is out must be finished before `close` may add a
      # close_notify (see `awaitSend`).
      SSL_set_quiet_shutdown(c.ssl, cint(n <= 0))
      if n > 0: return n
      case SSL_get_error(c.ssl, n.cint)
      of SSL_ERROR_WANT_WRITE, SSL_ERROR_WANT_READ: return 0
      else: raise newException(IOError, "navi: SSL_write failed")
  # In slices: Windows takes a write of any size into its buffers whole, and then there is
  # no telling a server that is busy with it from one that has gone silent.
  result = sysSend(c.fd, unsafeAddr data[off], min(left, 64 * 1024))
  if result < 0 and (wouldBlock() or interrupted()): return 0
  if result <= 0: raise newException(IOError, "navi: socket write failed")

proc tryRecv*(c: Conn): tuple[blocked: bool, data: string] =
  ## `recvSome` without the wait: `blocked` when there is nothing to read now, else one
  ## chunk, "" meaning that the peer closed. A TLS record that has arrived only in part
  ## (or carries no application data) reads as `blocked`, where `recvSome` would wait
  ## for the rest and hold up the write side.
  if not c.waitReadable(0): return (true, "")
  var buf = newStringUninit(naviReadBufSize)     # not `result`, see `recvSome`
  var n: int
  when defined(ssl):
    if not c.ssl.isNil:
      n = c.sslTryRead(buf)
      buf.setLen(max(n, 0))
      return (n < 0, buf)
  n = sysRecv(c.fd, addr buf[0], buf.len)
  if n < 0 and (wouldBlock() or interrupted()): return (true, "")
  buf.setLen(max(n, 0))
  (false, buf)

proc checkDeadline*(c: Conn) =
  ## Raise navi's TimeoutError once the overall deadline has lapsed. For a loop that may
  ## go on without ever having to wait.
  discard c.readBudgetMs()

proc waitEither*(c: Conn, write: bool) =
  ## Park until there is something to read or, with `write`, until the socket takes more.
  ## Bounded like a read: by the read stall limit, which does not run while the peer is
  ## still taking what was sent before, and by the overall deadline.
  var limit = startSend(nil, c.fd, c.readMs)
  while true:
    var pfd = initPollFd(c.fd, if write: pollRead or pollWrite else: pollRead)
    if pollWait(addr pfd, 1, c.withinDeadline(limit.waitMs)) > 0: return
    if limit.stalled(nil, c.fd):
      if write: raise newException(response.TimeoutError, writeTimeoutMsg(c.readMs))
      c.readTimedOut()

proc recvWithin*(c: Conn, ms: int): tuple[timedOut: bool, data: string] =
  ## A bounded read that leaves the connection usable when it expires: waits at most
  ## `ms` for the peer to say something and reads one chunk if it does, otherwise
  ## reports `timedOut` having consumed nothing. The `Expect: 100-continue` gate uses
  ## it to wait for the interim response and then carry on reading the same
  ## connection, which a plain `recvSome` + read timeout cannot do (that is terminal).
  ##
  ## Nothing is abandoned here: `waitReadable` only polls readiness, so on expiry not
  ## a byte has left the socket. The read that follows a ready poll gets what is LEFT
  ## of the same wait, so a readable socket carrying only TLS bookkeeping (a session
  ## ticket, a partial record) cannot park past it: giving that read a fresh full `ms`
  ## let the gate run to ~2x its own bound (issue #442).
  ##
  ## `ms` is the CALLER'S bound, and it never outranks the request's own: the wait is
  ## clamped to whatever is left of the total deadline, exactly as `readBudgetMs`
  ## clamps an ordinary read. Without that, a gate longer than the deadline (say
  ## `expectContinueMs = 5000` under `timeouts.total = 1000`) would park the thread for
  ## the full 5 s against a silent server and overshoot the deadline by 4 s. An expiry
  ## of the caller's own bound is reported (`timedOut`, the caller carries on); an
  ## expiry of the deadline is terminal and raises navi's TimeoutError, the same one
  ## `recvSome` raises when a read runs the budget out.
  if ms <= 0: return (true, "")
  var waitMs = ms
  var clamped = false                 # the deadline, not `ms`, is what ends this wait
  if c.bounded:
    let remaining = remainingMs(c.deadline)
    if remaining <= 0: c.readTimedOut()      # no budget left: never start the wait
    clamped = remaining < ms
    waitMs = min(waitMs, remaining)
  let deadline = deadlineAfter(waitMs)
  if not c.waitReadable(waitMs):
    # Decided by which bound was armed, not only by re-reading the clock: a poll can
    # wake a few ms early, and the time apparently left on the deadline would then pass
    # for the caller's own bound expiring, sending a body the gate should hold back.
    if clamped or (c.bounded and remainingMs(c.deadline) <= 0): c.readTimedOut()
    return (true, "")
  var bounded = c                   # a value copy: the caller's timeouts are untouched
  # The poll above already spent part of the wait; the read gets the remainder of it
  # (at least 1 ms, since 0 would mean "no read timeout at all").
  let left = recvTimeoutMs(deadline)
  bounded.readMs = if c.readMs <= 0: left else: min(c.readMs, left)
  try:
    result = (false, bounded.recvSome())
  except response.TimeoutError:
    # `clamped` speaks for this read only if it was given the rest of the wait, and not
    # a shorter per-read stall limit.
    if (clamped and bounded.readMs == left) or
       (c.bounded and remainingMs(c.deadline) <= 0): raise   # the whole-request deadline
    result = (true, "")

proc close*(c: Conn) =
  when defined(ssl):
    if not c.ssl.isNil:
      # The close_notify may have to wait behind the end of an upload. Bounded, and not
      # tried at all after a write that timed out (see `awaitSend`).
      const closeNotifyMs = 1000
      ErrClearError()
      let r = SSL_shutdown(c.ssl)
      if r < 0 and SSL_get_error(c.ssl, r) == SSL_ERROR_WANT_WRITE:
        try:
          if waitWritable(c.fd, closeNotifyMs): discard SSL_shutdown(c.ssl)
        except CatchableError: discard
      SSL_free(c.ssl)      # shuts down and frees the proxy's session (`hop`) as well
  if c.fd != osInvalidSocket:
    close(c.fd)
  when defined(ssl):
    # A shared ctx is freed with the client's context store, not here; only an
    # unshared one (bare TlsConfig, e.g. interop tests) is destroyed per connection.
    if c.ownsCtx and not c.ctx.isNil: c.ctx.destroyContext()

