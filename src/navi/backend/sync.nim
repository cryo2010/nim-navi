## Synchronous transport backend: blocking sockets we own directly.
##
## This does not use std/net's `Socket`/`dial`/`wrapConnectedSocket`. It owns the
## raw socket (std/nativesockets + the platform connect/send/recv), drives the
## TLS handshake and read/write itself (OpenSSL via openssl_ctx), and keeps only
## std/net's `newContext` (the verified TLS context, reached through
## openssl_ctx). `await` is an identity template so the shared engine's
## `await`-shaped body compiles to straight-line blocking code.

import std/[os, strutils, nativesockets, monotimes, times, base64]
import ./api, ./openssl_ctx, ./happyeyeballs, ./tls_store, ./tunnel, ./timing
import ../core/response  # for navi's TimeoutError
import ../core/socks
when defined(ssl):
  import std/openssl
when defined(posix):
  from std/posix import Sockaddr_un, TSa_Family

export api, tls_store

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
    if left > 0: deadline = getMonoTime() + initDuration(milliseconds = left)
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
    readMs: int         ## per-read stall timeout in ms; 0 blocks indefinitely
    deadline: MonoTime  ## absolute overall deadline; enforced when `bounded`
    bounded: bool       ## whether `deadline` is active (total timeout set)
    when defined(ssl):
      ssl: SslPtr       ## the TLS connection; nil for plain http
      ctx: SslContext   ## the (usually shared) SSL_CTX this connection used
      ownsCtx: bool     ## true only for an unshared ctx `close` must destroy
      slot: SessionSlot ## keeps the resumption link alive for the SSL's lifetime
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

proc tcpConnect(host: string, port: int, connectMs = 0): SocketHandle =
  ## Resolve `host` and connect to the first address that accepts a TCP
  ## connection (IPv4 or IPv6, in the resolver's order). With `connectMs` > 0 the
  ## connect is bounded (non-blocking connect + poll); otherwise it blocks (the
  ## OS default). Raises `TimeoutError` on a connect timeout, else `IOError`.
  ##
  ## `connectMs` bounds the WHOLE walk, not each address: every attempt takes what is
  ## left of one deadline opened here, so a proxy hostname with N blackholed addresses
  ## costs one budget rather than N (issue #442). The deadline opens BEFORE the
  ## resolve, so the name lookup is charged to it too. `happyConnect` and the
  ## establishment budget in `connect` bound their own phases the same way.
  var deadline: MonoTime
  if connectMs > 0:
    # Ahead of getAddrInfo on purpose: the resolve is a blocking call that can take
    # seconds against a slow or unreachable resolver, and it is part of the phase
    # `connectMs` bounds. Started after it, the budget would pay for the lookup and
    # then still hand the first address a full window. A resolve that eats the whole
    # budget now reports the connect timeout at the top of the loop.
    deadline = getMonoTime() + initDuration(milliseconds = connectMs)
  var ai = getAddrInfo(host, Port(port), AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP)
  defer: freeAddrInfo(ai)   # freed on every exit, including a raise mid-loop
  var it = ai
  var lastErr = "no address"
  var timedOut = false
  result = osInvalidSocket
  while it != nil:
    var left = 0
    if connectMs > 0:
      left = remainingMs(deadline)
      if left <= 0:
        timedOut = true; break        # the budget is spent: no further address
    let fd = createNativeSocket(it.ai_family, it.ai_socktype, it.ai_protocol)
    if fd != osInvalidSocket:
      # Disable Nagle: HTTP is request/response, and with Nagle on, the TLS
      # handshake's final flight plus the first request stall ~40ms on the peer's
      # delayed ACK -- paid on every fresh (unpooled) connection.
      setNoDelay(fd)
      if connectMs <= 0:
        if sysConnect(fd, it.ai_addr, SockLen(it.ai_addrlen)) == 0'i32:
          result = fd; break
        lastErr = osErrorMsg(osLastError()); close(fd)
      else:
        fd.setBlocking(false)
        if sysConnect(fd, it.ai_addr, SockLen(it.ai_addrlen)) == 0'i32:
          fd.setBlocking(true); result = fd; break     # connected immediately
        elif not connectInProgress():
          lastErr = osErrorMsg(osLastError()); close(fd)
        elif not waitWritable(fd, left):
          timedOut = true; close(fd)
        elif getSockOptInt(fd, SOL_SOCKET.int, SO_ERROR.int) != 0:
          lastErr = "connection refused"; close(fd)
        else:
          fd.setBlocking(true); result = fd; break     # async connect succeeded
    it = it.ai_next
  if result == osInvalidSocket:
    if timedOut:
      raise newException(response.TimeoutError, connectTimeoutMsg(connectMs))
    raise newException(IOError, "navi: could not connect to " & host & ": " & lastErr)

proc sendRaw(fd: SocketHandle, data: string) =
  var off = 0
  while off < data.len:
    let n = sysSend(fd, unsafeAddr data[off], data.len - off)
    if n <= 0: raise newException(IOError, "navi: socket write failed")
    off += n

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

proc startBudget(ms: int): EstablishBudget =
  ## Open an establishment budget of `ms` ms (<= 0 means unbounded).
  result.ms = ms
  if ms > 0: result.deadline = getMonoTime() + initDuration(milliseconds = ms)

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

# Byte-I/O primitives the shared tunnel drivers (backend/tunnel) mix in. `await`
# is the identity template above, so the drivers' `await sockWrite(...)` etc run
# these synchronously.
proc sockWrite(s: TunnelSock, data: string) =
  var off = 0
  while off < data.len:
    s.arm()
    let n = sysSend(s.fd, unsafeAddr data[off], data.len - off)
    if n <= 0:
      if n < 0 and lastIoTimedOut(): s.budgetExpired()
      raise newException(IOError, "navi: socket write failed")
    off += n

proc sockReadExactly(s: TunnelSock, n: int): string =
  ## Read exactly `n` bytes or raise; SOCKS5 replies are fixed-size frames.
  result = newString(n)
  var off = 0
  while off < n:
    s.arm()
    let r = sysRecv(s.fd, addr result[off], n - off)
    if r <= 0:
      if r < 0 and lastIoTimedOut(): s.budgetExpired()
      raise newException(IOError, "navi: SOCKS5 proxy closed the connection")
    off += r

proc sockReadSome(s: TunnelSock, max: int): string =
  ## One read of up to `max` bytes; returns "" at EOF. The CONNECT driver loops
  ## on this until the reply head is terminated, so a short read is expected -- and
  ## why the budget has to be re-armed here rather than once around the loop.
  result = newString(max)
  s.arm()
  let n = sysRecv(s.fd, addr result[0], max)
  if n < 0 and lastIoTimedOut(): s.budgetExpired()
  result.setLen(system.max(n, 0))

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

proc connect*(host: string, port: int, tls: bool, cfg: TlsConfig,
              proxy: ProxyTarget, alpn: seq[string] = @[],
              connectMs = 0, readMs = 0, totalMs = 0): Conn =
  ## Connect to `host:port` (IPv4 or IPv6), upgrading to TLS for https. Through a
  ## proxy, https targets get a CONNECT tunnel and http targets connect directly
  ## to the proxy (the engine sends an absolute-URI). `connectMs` bounds TCP
  ## connect + TLS handshake; `readMs` is the per-read stall limit; `totalMs` is
  ## the overall (per-attempt) deadline. TLS requires `-d:ssl`.
  # A total deadline also caps establishment when no explicit connect limit is set.
  let establishMs = establishMs(connectMs, totalMs)
  # ONE wall-clock budget for the whole phase -- TCP connect, the proxy handshake
  # and the TLS handshake all spend from it, matching the async backends' single
  # `withTimeout` around `establish` (issue #452).
  let budget = startBudget(establishMs)
  result.fd = osInvalidSocket
  result.readMs = readMs
  if totalMs > 0:
    result.deadline = getMonoTime() + initDuration(milliseconds = totalMs)
    result.bounded = true
  # Release the socket and TLS context if we don't finish connecting -- a failed
  # proxy CONNECT or TLS handshake would otherwise leak the fd (and an unshared
  # SSL_CTX, which has no destructor). A shared ctx is owned by the client's store,
  # so it is not freed here.
  var established = false
  defer:
    if not established:
      when defined(ssl):
        if not result.ssl.isNil: SSL_free(result.ssl)
        if result.ownsCtx and not result.ctx.isNil: result.ctx.destroyContext()
      if result.fd != osInvalidSocket:
        close(result.fd)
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
    result.fd = tcpConnect(proxy.host, proxy.port, budget.leftMs())
    # The tunnel drivers arm the socket timeouts themselves, per read, with what is
    # left of `budget`: a blanket SO_RCVTIMEO here would only bound each recv, which
    # a trickling proxy defeats by answering just inside every window (issue #452).
    let tunnel = TunnelSock(fd: result.fd, budget: budget)
    # SOCKS5 tunnels every target; an HTTP proxy tunnels only https (CONNECT) and
    # relays http via an absolute-URI request (no tunnel needed here).
    if proxy.kind == pkSocks5:
      socksConnect(tunnel, host, port, proxy.user, proxy.pass)
    elif tls:
      proxyConnect(tunnel, host, port, proxy.user, proxy.pass)
    if tls:
      when defined(ssl):
        (result.ctx, result.ownsCtx) = obtainContext(cfg.contextStore, cfg, alpn)
        result.slot = resumeSlot(cfg, host & ":" & $port)
        result.ssl = startClientTls(result.ctx, result.fd, host, cfg.wantsVerify,
                                    result.slot, handshakeWait(budget))
        result.protocol = negotiatedProtocol(result.ssl)
      else:
        raise newException(ValueError, "navi: https requires compiling with -d:ssl")
    # Hand the socket to the request phase with no leftover receive timeout: reads
    # poll and re-arm their own budget (`sslReadSome` / `recvSome`).
    if establishMs > 0: setIoTimeout(result.fd, 0)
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
      # One cell per TLS connection, allocated here (never on a read path): the
      # close_notify verdict `closedCleanly` reports (issue #426).
      result.uncleanEof = new(bool)
  established = true

proc rearm*(c: var Conn, readMs = 0, totalMs = 0) =
  ## Re-apply the current config's read timeout and per-attempt total deadline to a
  ## connection taken from the idle pool, so a reused connection honors navi's live-
  ## config contract (`client.config.timeouts.*` read live per request) rather than
  ## carrying the values it was opened with (issue #360). `readMs` bounds each read;
  ## `totalMs` arms a fresh absolute deadline (0 = unbounded, clearing any prior one).
  c.readMs = readMs
  if totalMs > 0:
    c.deadline = getMonoTime() + initDuration(milliseconds = totalMs)
    c.bounded = true
  else:
    c.bounded = false

proc sendAll*(c: Conn, data: string) =
  if data.len == 0: return
  when defined(ssl):
    if not c.ssl.isNil:
      var off = 0
      while off < data.len:
        ErrClearError()   # see `sslReadSome`: SSL_get_error needs an empty error queue
        let n = SSL_write(c.ssl, cast[cstring](unsafeAddr data[off]), data.len - off).int
        if n <= 0: raise newException(IOError, "navi: SSL_write failed")
        off += n
      return
  sendRaw(c.fd, data)

proc sendBody*(c: Conn, data: string) = sendAll(c, data)
  ## `sendAll` that is sure to fail if the peer is gone (see the asyncdispatch twin).

proc waitReadable(c: Conn, ms: int): bool =
  ## True when the socket has data ready within `ms`. Checks OpenSSL's decrypted
  ## buffer first: `poll` sees the raw fd, so bytes SSL already drained off it
  ## and buffered would otherwise be missed. A hangup or error reads as ready so
  ## the recv that follows surfaces the real error instead of a stray timeout.
  when defined(ssl):
    if not c.ssl.isNil and SSL_pending(c.ssl) > 0:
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

when defined(ssl):
  proc markUncleanEof(c: Conn) {.inline.} =
    ## Remember that the TLS stream ended without a close_notify. Writes through the
    ## shared cell, so the flag survives the Conn being passed by value.
    if not c.uncleanEof.isNil: c.uncleanEof[] = true

  proc sslReadSome(c: Conn, buf: var string): int =
    ## One SSL_read of up to `buf.len` bytes, bounded by the read budget. Returns the
    ## byte count (>0), or 0 for a clean peer EOF; raises navi's TimeoutError when the
    ## budget lapses and IOError on a genuine transport/protocol error.
    ##
    ## Why this is not a single `waitReadable` + `SSL_read`: `select` sees the raw fd,
    ## so it reports "readable" as soon as ANY bytes land -- including a TLS 1.3
    ## NewSessionTicket or a partial record that carries no application data. SSL_read
    ## then consumes those non-application bytes and issues a fresh blocking `recv` on
    ## the fd for the rest; on a post-handshake-silent server that recv parks the whole
    ## thread forever (the sync stall-timeout gap, issue #386). We arm SO_RCVTIMEO to
    ## what is LEFT of the budget around each SSL_read so that inner recv cannot block
    ## past the deadline: an expired receive timeout on a blocking socket surfaces as
    ## SSL_ERROR_WANT_READ or SSL_ERROR_SYSCALL+EAGAIN, which we treat as "the read
    ## timed out" once the budget is spent (NOT as a transient to spin on, and NOT as
    ## an EOF). While budget remains we re-select and retry, so a genuine trickle of
    ## non-application records does not falsely time out.
    ##
    ## The budget is ONE deadline for the whole read, not one per syscall: the readiness
    ## wait and the recv inside SSL_read both spend from it. Arming SO_RCVTIMEO with the
    ## pre-wait budget instead let a ticket or a partial record arriving at the very end
    ## of the window buy a second full window inside SSL_read, so a single read could
    ## stall for ~2x `timeouts.read` and overshoot `timeouts.total` (which is only
    ## rechecked between reads) by as much (issue #442).
    while true:
      let waitMs = c.readBudgetMs()   # raises if the total deadline already lapsed
      var deadline: MonoTime
      if waitMs > 0:
        deadline = getMonoTime() + initDuration(milliseconds = waitMs)
      if waitMs > 0 and not c.waitReadable(waitMs):
        c.readTimedOut()
      # Bound the blocking recv OpenSSL runs under SSL_read: without this a readable
      # fd carrying only ticket/partial-record bytes wedges the thread here forever.
      # The wait above may have spent nearly all of the budget, so arm what is LEFT of
      # it (never 0, which the kernel reads as "block indefinitely").
      if waitMs > 0: setIoTimeout(c.fd, recvTimeoutMs(deadline))
      # OpenSSL's error queue is per THREAD, not per SSL, and `SSL_get_error` is
      # documented to be reliable only when that queue was empty before the I/O call:
      # a stale entry (another pooled connection's teardown, a failed handshake)
      # otherwise reports SSL_ERROR_SSL for what is really a would-block and fails a
      # healthy read. Clear it before every SSL_* call.
      ErrClearError()
      let n = SSL_read(c.ssl, addr buf[0], buf.len).int
      # Read the syscall verdict BEFORE anything else touches errno/WSAGetLastError:
      # `setIoTimeout` below is itself a setsockopt, and on Winsock a successful call
      # does not clear the thread's last error, so asking afterwards is not reliable.
      let ioTimedOut = n < 0 and lastIoTimedOut()
      if waitMs > 0: setIoTimeout(c.fd, 0)   # clear; the next read re-arms its own budget
      if n > 0: return n
      case SSL_get_error(c.ssl, n.cint)
      of SSL_ERROR_ZERO_RETURN: return 0     # peer sent close_notify: clean EOF
      of SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE:
        # Would block. With no budget armed (waitMs == 0) the recv OpenSSL ran blocked
        # indefinitely, so a would-block here can only be a mid-record boundary: loop
        # to re-select and read the rest. With a budget armed the recv already spent
        # what was left of it (SO_RCVTIMEO) before returning would-block -- the budget
        # is gone, so this is the read timeout and not a transient to spin on.
        if waitMs > 0: c.readTimedOut()
        continue
      of SSL_ERROR_SYSCALL:
        # OpenSSL read the fd directly, so a would-block (our expired SO_RCVTIMEO, or a
        # transient under a receive timeout) surfaces here as SSL_ERROR_SYSCALL with
        # errno EAGAIN/EWOULDBLOCK -- NOT a close. Distinguish it from a genuine
        # transport EOF/error: treat would-block as the read timeout (mirroring
        # WANT_READ), and only a real syscall failure/EOF as the end of the stream.
        # `lastIoTimedOut` is the platform-correct test: a lapsed SO_RCVTIMEO is
        # EAGAIN/EWOULDBLOCK on POSIX but WSAETIMEDOUT on a blocking Winsock socket,
        # and the WSAEWOULDBLOCK-only check this used to do classified an expired read
        # budget on Windows as an unclean EOF instead of navi's TimeoutError (#442).
        if ioTimedOut: c.readTimedOut()
        # n == 0 (unexpected EOF) or a real errno. Still reported as a close, so an
        # EOF before any response keeps being classified as a keep-alive race and
        # replayed, but it is NOT a close_notify: record that so the engine can
        # reject a read-until-close body that ends here (issue #426).
        c.markUncleanEof()
        return 0
      of SSL_ERROR_SSL:
        raise newException(IOError, "navi: TLS read failed")
      else:
        c.markUncleanEof()
        return 0   # any other code -> treat as EOF, and an unauthenticated one

proc recvSome*(c: Conn): string =
  ## One chunk of up to `naviReadBufSize` bytes; "" means the peer closed. Waits up to
  ## the read stall limit -- capped by the time left to the overall deadline -- then
  ## reads what is available in a single read (no fill-the-buffer loop). Raises navi's
  ## TimeoutError on a per-read stall or an expired total deadline.
  result = newStringUninit(naviReadBufSize)   # overwritten by the read then setLen(n): no zero-fill
  var n: int
  when defined(ssl):
    if not c.ssl.isNil:
      n = sslReadSome(c, result)
      if n <= 0: result.setLen(0) else: result.setLen(n)
      return
  let waitMs = c.readBudgetMs()   # raises if the total deadline already lapsed
  if waitMs > 0 and not c.waitReadable(waitMs):
    c.readTimedOut()
  # No SO_RCVTIMEO to arm on this path, so there is no stale budget to overshoot with
  # (issue #442): a plain socket that polls readable has bytes (or a hangup) waiting,
  # and this single recv takes whatever that is without blocking. Only the TLS path can
  # wake on bytes that carry no application data and have to read again.
  n = sysRecv(c.fd, addr result[0], result.len)
  if n <= 0:
    result.setLen(0)
  else:
    result.setLen(n)

# --- full duplex: writing and reading without waiting for either ----------------
# For a request body sent while the response is read (`stream()` with a body): one
# thread serves both directions, so neither call may block on its own.

proc trySend*(c: Conn, data: string, off: int): int =
  ## Write as much of `data[off..^1]` as goes out without waiting, 64 KiB or one TLS
  ## record at most: the count written, 0 when the socket takes nothing now. Raises IOError when
  ## the connection is gone. After a 0 the next write must offer the same bytes again
  ## (more may follow them, and the string may have moved).
  let left = data.len - off
  if left <= 0: return 0
  c.fd.setBlocking(false)
  defer: c.fd.setBlocking(true)
  when defined(ssl):
    if not c.ssl.isNil:
      discard SSL_ctrl(c.ssl, SSL_CTRL_MODE.cint, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER, nil)
      ErrClearError()
      let n = SSL_write(c.ssl, cast[cstring](unsafeAddr data[off]), min(left, 16 * 1024)).int
      let wouldBlock = n < 0 and lastIoTimedOut()
      if n > 0: return n
      case SSL_get_error(c.ssl, n.cint)
      of SSL_ERROR_WANT_WRITE, SSL_ERROR_WANT_READ: return 0
      of SSL_ERROR_SYSCALL:
        if wouldBlock: return 0
      else: discard
      raise newException(IOError, "navi: SSL_write failed")
  # In slices: Windows takes a write of any size into its buffers whole, and then there is
  # no telling a server that is busy with it from one that has gone silent.
  result = sysSend(c.fd, unsafeAddr data[off], min(left, 64 * 1024))
  if result < 0 and lastIoTimedOut(): return 0
  if result <= 0: raise newException(IOError, "navi: socket write failed")

proc tryRecv*(c: Conn): tuple[blocked: bool, data: string] =
  ## `recvSome` without the wait: `blocked` when there is nothing to read now, else one
  ## chunk, "" meaning that the peer closed. A TLS record that has arrived only in part
  ## (or carries no application data) reads as `blocked`, where `recvSome` would wait
  ## for the rest and hold up the write side.
  when defined(ssl):
    if not c.ssl.isNil:
      result.data = newStringUninit(naviReadBufSize)
      c.fd.setBlocking(false)
      defer: c.fd.setBlocking(true)
      ErrClearError()
      let n = SSL_read(c.ssl, addr result.data[0], result.data.len).int
      let wouldBlock = n < 0 and lastIoTimedOut()
      result.data.setLen(max(n, 0))
      if n > 0: return
      case SSL_get_error(c.ssl, n.cint)       # the verdicts of `sslReadSome`
      of SSL_ERROR_ZERO_RETURN: return
      of SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE: result.blocked = true
      of SSL_ERROR_SYSCALL:
        if wouldBlock: result.blocked = true
        else: c.markUncleanEof()
      of SSL_ERROR_SSL: raise newException(IOError, "navi: TLS read failed")
      else: c.markUncleanEof()
      return
  if not c.waitReadable(0): return (true, "")
  result.data = newStringUninit(naviReadBufSize)
  result.data.setLen(max(sysRecv(c.fd, addr result.data[0], result.data.len), 0))

proc checkDeadline*(c: Conn) =
  ## Raise navi's TimeoutError once the overall deadline has lapsed. For a loop that may
  ## go on without ever having to wait.
  discard c.readBudgetMs()

proc waitEither*(c: Conn, write: bool) =
  ## Park until there is something to read or, with `write`, until the socket takes more.
  ## Bounded like a read: by the read stall limit and the overall deadline.
  let ms = c.readBudgetMs()
  var pfd = initPollFd(c.fd, if write: pollRead or pollWrite else: pollRead)
  if pollWait(addr pfd, 1, if ms <= 0: -1 else: ms) == 0: c.readTimedOut()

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
  let deadline = getMonoTime() + initDuration(milliseconds = waitMs)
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
      discard SSL_shutdown(c.ssl)
      SSL_free(c.ssl)
  if c.fd != osInvalidSocket:
    close(c.fd)
  when defined(ssl):
    # A shared ctx is freed with the client's context store, not here; only an
    # unshared one (bare TlsConfig, e.g. interop tests) is destroyed per connection.
    if c.ownsCtx and not c.ctx.isNil: c.ctx.destroyContext()

