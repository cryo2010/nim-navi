## Asynchronous transport backend built on chronos stream transports.
##
## Plaintext connections read/write through an AsyncStream reader/writer pair; TLS
## connections run OpenSSL over the raw chronos `StreamTransport` via the
## memory-BIO pump in `chronos_tls` (so the backend reaches full parity with the
## sync/asyncdispatch OpenSSL backends: ALPN + HTTP/2, TLS 1.3, cipher selection,
## mTLS, and session resumption). TLS therefore requires compiling with `-d:ssl`
## (it links OpenSSL, exactly as the other native backends do).

import std/[strutils, base64]
from std/nativesockets import SocketHandle
import pkg/chronos, pkg/chronos/transports/stream
import pkg/chronos/streams/asyncstream
import ./api
import ./tls_store, ./lifetime, ./tunnel, ./timing, ./fairness, ./chronos_write, ./chronos_timers, ./unsent,
  ./chronos_idle, ./unixpath, ./resolver, ./resolve_chronos
import ../core/response  # for navi's TimeoutError
import ../core/cancel
import ../core/socks

const shutdownGraceMs = 1000
  ## upper bound on the FIN handshake `gracefulShutdown` waits for before `close`
  ## falls through to `closesocket` anyway
from ./happyeyeballs import heAttemptDelayMs, keepFailure
when defined(ssl):
  import ./openssl_ctx, ./chronos_tls

export api except accepts, tlsName
export chronos, tls_store
export lifetime.closeLifetime

type
  BodySink* = proc(data: string): Future[void] {.closure.}
    ## Streaming download sink for the chronos backend. Awaitable: the engine
    ## `await`s it, so a slow sink applies cooperative backpressure (stalling the
    ## per-read loop) rather than buffering the whole body in memory. Takes an owned
    ## `string` (navi's native body type, an 8-bit-clean byte buffer): the chunk
    ## crosses an `await` so it must be owned, not a borrowed view; being navi's own
    ## body type lets the engine move each chunk in with no copy.

  GatedBodySink* = proc(data: string): Future[bool] {.closure.}
    ## A response sink for `request()` that can stop the download early. Like
    ## `BodySink` it receives decoded body chunks of the FINAL surfaced response and
    ## is awaited (backpressure), but returns `Future[bool]`: `true` keeps the
    ## transfer going, `false` stops it cleanly (the request returns normally with
    ## `res.body == ""` and `res.bodyTruncated == true`). Only the final response's
    ## body is delivered; redirect/retry/digest/thrown-error bodies never reach it. A
    ## bare closure (no chronos raises annotation, portable spelling); the wrap site
    ## discharges chronos's strict gcsafe/raises obligation with a cast.

  AsyncBodyProducer* = proc(): Future[string] {.closure.}
    ## Pull-based upload source for the chronos backend: returns the next body chunk
    ## (or "" at end of body). The engine `await`s each call, so producing a chunk may
    ## itself await -- e.g. reading from a streaming download to pipe it into the
    ## upload in constant memory. The async analog of the sync `BodyProducer`
    ## (`core/request.nim`); its Future type is backend-specific, so it lives here
    ## rather than on `Request` and threads through the send paths (mirroring
    ## `BodySink`). A bare closure so a plain `{.async.}` proc assigns to it directly
    ## (no chronos raises annotation, portable spelling); the send site discharges
    ## chronos's strict gcsafe/raises obligation with a cast, as the sink path does.
    ## Not replayable, like `bodyStream`.

type
  ParkedRead = object
    ## One-slot holder for an in-flight read abandoned by an expired `recvWithin`
    ## (see `Conn.parked`). At most one read is ever outstanding per connection, so
    ## a single slot is the whole bookkeeping.
    fut: Future[string]

  Conn* = object
    transport: StreamTransport
    reader: AsyncStreamReader  ## plaintext only; nil for TLS
    writer: AsyncStreamWriter  ## plaintext only; nil for TLS
    when defined(ssl):
      tls: ChronosTls          ## OpenSSL pump; nil if plaintext
    protocol*: string    ## negotiated ALPN protocol ("h2" / "http/1.1" / "")
    proxyAuth*: string   ## for the requests that this proxy reads itself: see
                         ## `absoluteFormAuth`
    readMs: int          ## per-read stall timeout in ms; 0 blocks indefinitely
    writeLock: AsyncLock ## plaintext only: whoever has to wait for it can still be
                         ## cancelled without its bytes going out (TLS has its own)
    waits: ref WriteQueue ## the writes under way: `recvSome` leaves a peer that is
                         ## still taking an upload to them
    parked: ref ParkedRead
                         ## the read a `recvWithin` started and abandoned when its
                         ## bound expired. chronos CAN cancel a read, but a cancelled
                         ## `readOnce` gives no way to recover bytes it had already
                         ## taken off the transport, so the read is parked and resumed
                         ## instead -- the same contract as the asyncdispatch backend,
                         ## which has no cancellation at all. A `ref` so every value
                         ## copy of the Conn shares the one slot.

when defined(ssl):
  # openssl_ctx builds contexts through std/net, whose procs are declared
  # `raises: [Exception]`. chronos's `{.async.}` tracks effects strictly and
  # forbids a bare `Exception`, so these thin wrappers narrow it to navi's
  # CatchableError contract at the backend boundary.
  proc obtainCtx(cfg: TlsConfig, alpn: seq[string]): tuple[ctx: SslContext, owned: bool] =
    try:
      result = obtainContext(cfg.contextStore, cfg, alpn)
    except CatchableError as e:
      raise e
    except Exception as e:
      raise newException(IOError, "navi: TLS context setup failed: " & e.msg)

  proc obtainProxyCtx(cfg: TlsConfig): tuple[ctx: SslContext, owned: bool] =
    try:
      result = obtainProxyContext(cfg)
    except CatchableError as e:
      raise e
    except Exception as e:
      raise newException(IOError, "navi: TLS context setup failed: " & e.msg)

  proc destroyCtx(ctx: SslContext) =
    try: ctx.destroyContext()
    except CatchableError: discard
    except Exception: discard

# Byte-I/O primitives the shared tunnel drivers (backend/tunnel) mix in.
# `c` is the half-built connection: a transport, plus the session with an https:// proxy.
proc sockWrite(c: Conn, s: string) {.async.} =
  when defined(ssl):
    if not c.tls.isNil:
      await c.tls.write(s)
      return
  discard await c.transport.write(s)

proc sockReadExactly(c: Conn, n: int): Future[string] {.async.} =
  ## Read exactly `n` bytes or raise; SOCKS5 replies are fixed-size frames.
  var buf = newString(n)
  var off = 0
  while off < n:
    let r = await c.transport.readOnce(addr buf[off], n - off)
    if r <= 0: raise newException(IOError, "navi: SOCKS5 proxy closed the connection")
    off += r
  buf

proc sockReadSome(c: Conn, max: int): Future[string] {.async.} =
  ## One read of up to `max` bytes; `readOnce` yields 0 only at EOF, so "" means
  ## EOF. The CONNECT driver loops on this until the reply head is terminated. From an
  ## https:// proxy it is one TLS record, which can be longer than `max`.
  when defined(ssl):
    if not c.tls.isNil: return await c.tls.readSome()
  var buf = newString(max)
  let n = await c.transport.readOnce(addr buf[0], max)
  buf.setLen(n)
  buf

proc proxyConnect(c: Conn, host: string, port: int, user, pass: string) {.async.} =
  proxyConnectDriver(c, host, port, user, pass)

proc socksConnect(c: Conn, host: string, port: int, user, pass: string) {.async.} =
  socksConnectDriver(c, host, port, user, pass)

proc unixTAddress(path: string): TransportAddress =
  ## Not `initTAddress`, which cuts a long path short, and so dials another socket.
  checkUnixPath(path)
  result = TransportAddress(family: AddressFamily.Unix, port: Port(1))
  if path.len > 0: copyMem(addr result.address_un[0], unsafeAddr path[0], path.len)

proc discardLoser(f: Future[StreamTransport]) {.async.} =
  ## Cancel a losing Happy Eyeballs attempt; if it had already connected, close the
  ## transport so a late winner-loser tie does not leak it.
  try: await f.cancelAndWait()
  except CatchableError: discard
  if f.completed:
    try: await f.read().closeWait()
    except CatchableError: discard

proc happyConnect*(addrs: seq[TransportAddress]):
    Future[tuple[transport: StreamTransport, idx: int]] {.async.} =
  ## Happy Eyeballs (RFC 8305): start chronos connects to `addrs` (interleaved by
  ## family) staggered by ~250ms and return the (transport, index) of the first to
  ## complete, so a slow or blackholed address does not stall the others. Losing
  ## attempts are cancelled (chronos structured cancellation reclaims them cleanly).
  if addrs.len == 0:
    raise newException(IOError, "navi: no address to connect to")
  var
    inflight: seq[tuple[fut: Future[StreamTransport], idx: int]]
    nextIdx = 0
    lastStart = Moment.now()
    lastErr: ref CatchableError
  try:
    while true:
      # Start the next attempt: the first at once; the rest when nothing is in
      # flight or the stagger window has elapsed.
      if nextIdx < addrs.len and
         (inflight.len == 0 or Moment.now() - lastStart >= heAttemptDelayMs.milliseconds):
        # Disable Nagle to match the sync/asyncdispatch backends: without it a
        # streamed upload's trailing partial segments stall on delayed-ACK (~40ms
        # each), collapsing throughput by ~10x.
        let f: Future[StreamTransport] =
          connect(addrs[nextIdx], flags = {SocketFlags.TcpNoDelay})
        inflight.add (f, nextIdx)
        inc nextIdx
        lastStart = Moment.now()
        continue
      if inflight.len == 0:
        break                       # nothing pending and nothing left to start
      # Wait for any attempt to finish, or -- if attempts remain -- the stagger
      # window, whichever is first.
      var cands: seq[FutureBase]
      for e in inflight: cands.add FutureBase(e.fut)
      var timer: Future[void] = nil
      if nextIdx < addrs.len:
        timer = sleepAsync(heAttemptDelayMs.milliseconds)
        cands.add FutureBase(timer)
      discard await race(cands)
      if timer != nil and not timer.finished: await timer.cancelAndWait()
      # Harvest finished attempts: first success wins; failures are dropped.
      var i = 0
      while i < inflight.len:
        let e = inflight[i]
        if e.fut.finished:
          if e.fut.completed:
            let t = e.fut.read()
            inflight.delete(i)
            for other in inflight: asyncSpawn discardLoser(other.fut)  # cancel losers
            return (t, e.idx)
          else:                       # failed or cancelled
            lastErr = e.fut.error
            inflight.delete(i)
        else:
          inc i
  except CatchableError:
    for e in inflight: asyncSpawn discardLoser(e.fut)
    raise
  if lastErr != nil: raise lastErr
  raise newException(IOError, "navi: could not connect")

proc close*(c: Conn): Future[void] {.async.}    # `connect` disposes with it

proc connect*(host: string, port: int, tls: bool, cfg: TlsConfig,
              proxy: ProxyTarget, alpn: seq[string] = @[],
              connectMs = 0, readMs = 0, totalMs = 0,
              abort: CancelToken = nil): Future[Conn] {.async.} =
  ## `connectMs` bounds establishment (name lookup + TCP connect + TLS handshake); `readMs` is
  ## stored for per-read timeouts. `totalMs` is enforced by the chronos entry's
  ## guard (structured cancellation), so it is unused here. `alpn` (e.g.
  ## @["h2","http/1.1"]) is offered on the TLS handshake; the negotiated protocol
  ## lands in `Conn.protocol`. TLS requires `-d:ssl`. Raises `ClientClosedError` if the
  ## client that `cfg` belongs to is closed, before or during the connect. `abort` is
  ## for asyncdispatch: cancel the future instead.
  discard totalMs
  requireOpen(cfg.contextStore)
  var conn: Conn
  conn.readMs = readMs
  conn.proxyAuth = proxy.absoluteFormAuth(tls)
  conn.writeLock = newAsyncLock()
  conn.waits = new(WriteQueue)
  conn.parked = new(ParkedRead)   # empty; filled only by an expired `recvWithin`

  proc establish() {.async.} =
    if proxy.kind == pkUnix:
      # chronos dials it like any StreamTransport. TLS still layers over it using the
      # URL host.
      let transport = await connect(unixTAddress(proxy.host))
      conn.transport = transport
      if tls:
        when defined(ssl):
          try:
            let slot = resumeSlot(cfg, host & ":" & $port)
            let (ctx, owned) = obtainCtx(cfg, alpn)
            let tlsc =
              try: newChronosTls(transport, ctx, host, cfg.wantsVerify, slot)
              finally: (if owned: destroyCtx(ctx))    # the SSL holds its own reference
            conn.tls = tlsc
            await tlsc.handshake()
            verifyPeer(tlsc.sslPtr, host, cfg.wantsVerify, slot)
            postHandshakeVerify(tlsc.sslPtr, host, cfg, slot)
            conn.protocol = negotiatedProtocol(tlsc.sslPtr)
          except CatchableError:
            # The same teardown the TCP branch runs, and it must run on a cancel too.
            # Without it a failed handshake or a failed chain/hostname/pin check
            # leaves `conn.tls` pointing at a live, fully handshaken SSL (and leaks
            # it, its BIOs and the fd): the caller would then send the request over a
            # session whose identity check did NOT pass. Nil it so no Conn ever
            # leaves `connect` unverified.
            if not conn.tls.isNil:
              await noCancel conn.tls.close()      # frees the ssl + the transport
              conn.tls = nil
            else:
              (try: await noCancel transport.closeWait() except CatchableError: discard)
            raise
        else:
          raise newException(ValueError,
            "navi: the chronos backend requires -d:ssl for https")
      else:
        conn.reader = newAsyncStreamReader(transport)
        conn.writer = newAsyncStreamWriter(transport)
      return
    let dialHost = if proxy.isSet: proxy.host else: host
    let dialPort = if proxy.isSet: proxy.port else: port
    let found = await lookUpChronos(dialHost)
    if found.why.len > 0: raise unresolved(dialHost, found.why)
    var pool: seq[TransportAddress]
    for ip in found.ips: pool.add initTAddress(ip, Port(dialPort))

    when not defined(ssl):
      if tls or proxy.tls:
        raise newException(ValueError,
          "navi: the chronos backend requires -d:ssl for https")
      var lastErr: ref CatchableError
      while pool.len > 0:
        let (transport, idx) = await happyConnect(pool)
        conn.transport = transport
        try:
          if proxy.kind == pkSocks5:
            await socksConnect(conn, host, port, proxy.user, proxy.pass)
          elif proxy.usesConnect(tls):
            await proxyConnect(conn, host, port, proxy.user, proxy.pass)
          conn.reader = newAsyncStreamReader(transport)
          conn.writer = newAsyncStreamWriter(transport)
          return
        except CancelledError:                 # see the TLS branch below
          (try: await noCancel transport.closeWait() except CatchableError: discard)
          raise
        except CatchableError as e:
          (try: await transport.closeWait() except CatchableError: discard)
          conn.reader = nil; conn.writer = nil
          pool.delete(idx); lastErr.keepFailure(e)
      raise lastErr
    else:
      # Build the target's context before anything is dialled, so that bad TLS material
      # fails at once. One built for a bare TlsConfig is ours: it serves every address
      # and goes at the end, as an SSL holds a reference of its own. A shared one is
      # NOT kept: the client can be closed, and the context freed, during any `await`
      # below, so it is asked for again where the SSL is made.
      var ownCtx: SslContext
      if tls:
        let (ctx, owned) = obtainCtx(cfg, alpn)
        if owned: ownCtx = ctx
      try:
        var lastErr: ref CatchableError
        # Happy-Eyeballs TCP race, then proxy/TLS on the winner; on a handshake
        # failure drop that address and re-race the rest (handshake-aware fallback).
        while pool.len > 0:
          var transport: StreamTransport
          var idx: int
          try:
            (transport, idx) = await happyConnect(pool)
          except CancelledError as e:
            raise e                 # a cancel is never an address that failed
          except CatchableError as e:
            # Nothing connected. An address that did answer and then failed says more
            # than the ones that never did.
            raise (if lastErr.isNil: e else: lastErr)
          conn.transport = transport
          try:
            if proxy.tls:
              # Verified before the first byte of the CONNECT, the credentials or the
              # request is written (#483).
              let (hopCtx, hopOwned) = obtainProxyCtx(cfg)
              let hopSlot = proxyResumeSlot(cfg, proxy.host, proxy.port)
              try:
                try:
                  conn.tls = newChronosTls(transport, hopCtx, proxy.host, true, hopSlot)
                finally:
                  # The SSL holds its own reference, so an unshared context can go.
                  if hopOwned: destroyCtx(hopCtx)
                await conn.tls.handshake()
                verifyPeer(conn.tls.sslPtr, proxy.host, true, hopSlot)
              except CancelledError as e:
                raise e
              except CatchableError as e:
                blameProxy(e)
                raise e
            # SOCKS5 tunnels every target; an HTTP proxy only what needs a CONNECT.
            if proxy.kind == pkSocks5:
              await socksConnect(conn, host, port, proxy.user, proxy.pass)
            elif proxy.usesConnect(tls):
              await proxyConnect(conn, host, port, proxy.user, proxy.pass)
            if tls:
              let slot = resumeSlot(cfg, host & ":" & $port)
              let ctx = if ownCtx.isNil: obtainCtx(cfg, alpn).ctx else: ownCtx
              if conn.tls.isNil:
                conn.tls = newChronosTls(transport, ctx, host, cfg.wantsVerify, slot)
              else:
                conn.tls.stackTls(ctx, host, cfg.wantsVerify, slot)
              let tlsc = conn.tls
              # Drive the handshake now so a verification failure raises here, not
              # mid-read; verifyPeer re-checks the chain + hostname/IP identity.
              await tlsc.handshake()
              # The slot makes a rejection evict this peer's cached session (#440).
              verifyPeer(tlsc.sslPtr, host, cfg.wantsVerify, slot)
              postHandshakeVerify(tlsc.sslPtr, host, cfg, slot)  # SPKI pin + callback
              conn.protocol = negotiatedProtocol(tlsc.sslPtr)
            elif not proxy.tls:        # else the proxy's session carries the request
              conn.reader = newAsyncStreamReader(transport)
              conn.writer = newAsyncStreamWriter(transport)
            return                                   # established
          except CancelledError:
            # A structured cancel (a `timeouts.total` guard, a CancelToken, or the
            # connect bound) is not an address that failed: tearing the attempt down
            # and carrying on would re-race the remaining addresses with no bound
            # left, so a cancelled connect could run for minutes. Clean up this
            # attempt and let the cancellation out.
            if not conn.tls.isNil:
              await noCancel conn.tls.close()        # frees ssl + transport
              conn.tls = nil
            else:
              (try: await noCancel transport.closeWait() except CatchableError: discard)
            conn.reader = nil; conn.writer = nil
            raise
          except CatchableError as e:
            if not conn.tls.isNil:
              await conn.tls.close()                 # frees ssl + transport
              conn.tls = nil
            else:
              (try: await transport.closeWait() except CatchableError: discard)
            conn.reader = nil; conn.writer = nil
            pool.delete(idx); lastErr.keepFailure(e)
        raise lastErr
      finally:
        if not ownCtx.isNil: destroyCtx(ownCtx)

  # Keep the establish future and await it after the timeout check (the same shape
  # as the asyncdispatch backend). chronos's `withTimeout` completes `false` ONLY on
  # the timeout: a FAILED inner future completes it with `true` and its exception is
  # discarded (asyncfutures `completeFuture`: `if fut.failed() or fut.completed():
  # retFuture.complete(true)`). Reading the future back is therefore what makes every
  # establishment error -- DNS, refused, handshake, chain/hostname verification, SPKI
  # pin -- reach the caller instead of `connect` returning a half-built Conn that
  # fails later with a generic "send on a closed connection".
  let est = establish()
  # Closing the client cancels `est`, whose teardown then runs as for any other cancel.
  let hook = onClose(cfg.contextStore, proc() = est.cancelSoon())
  proc dispose() {.async.} =
    ## End `est`, and close what it may have finished in the meantime.
    await est.cancelAndWait()
    if est.completed: await conn.close()
  try:
    # Not `est` itself, so that a CancelledError here can only mean that the caller was
    # cancelled, and is reported as that even if the client closes at the same moment.
    let done = if connectMs > 0: await est.withinMs(connectMs)
               else: (await est.join(); true)
    if not done:
      await noCancel dispose()
      if not cfg.contextStore.isClosed:
        raise newException(response.TimeoutError, connectTimeoutMsg(connectMs))
  except CancelledError as e:
    await noCancel dispose()
    raise e
  finally:
    forget(cfg.contextStore, hook)
  if cfg.contextStore.isClosed:       # perhaps only while `est` was finishing
    await noCancel dispose()
    raise closedError()
  await est
  return conn

template yieldSlice() =
  ## Give the event loop a turn when this thread's connection I/O has run a whole
  ## fairness slice without one (see `fairness`). A zero-length sleep is a timer
  ## that is already due, so the next `poll()` resumes us after it has serviced
  ## every ready transport. Not `stepsAsync(1)`: chronos ignores pending ticks when
  ## it computes the poll timeout, so with no other work queued that would block
  ## in the selector forever.
  if sliceSpent():
    await sleepAsync(ZeroDuration)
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
  let parks = not ioFut.finished()
  await ioFut
  if parks: sliceRestart()

proc sendAll*(c: Conn, data: string, fair = true): Future[void] {.async.} =
  ## Write all of `data`, giving up when the peer takes nothing of it for `readMs`
  ## (see `boundedWrite`). chronos's `fastWrite` writes straight into a writable
  ## socket, so an upload whose send buffer keeps draining never returns to the loop
  ## on its own; with `fair` (the default) the call yields once the write is done if
  ## the thread's slice is spent (#462). The write is issued first, synchronously, so
  ## concurrent un-awaited `sendAll` calls on one Conn enter the transport's FIFO
  ## write lock (and reach the wire) in call order: a WebSocket's automatic pong or
  ## Close reply cannot overtake a frame the user sent before it. A cancel landing on
  ## the trailing yield therefore finds the bytes already written. The h2 mux passes
  ## `fair = false` and runs the yield itself before it records a stream as on the
  ## wire, which its send chain keeps in order.
  block write:
    when defined(ssl):
      if not c.tls.isNil:
        c.tls.stallMs = c.readMs
        c.tls.waits = c.waits
        awaitFairVoid(c.tls.write(data))
        break write
    # A conn with neither a live TLS session nor a plaintext writer is closed/half-
    # established (e.g. a connection whose ALPN never resolved under event-loop
    # starvation, mis-routed onto the h1 path): writing would deref a nil
    # AsyncStreamWriter and SIGSEGV. Raise a typed transport error instead, so the
    # h1 write-time classifier tears the conn down and retries on a fresh one rather
    # than crashing the whole loop (surfaced by the h2 headerbomb chaos mode).
    if c.writer.isNil:
      raise newException(IOError, "navi: send on a closed connection")
    awaitFairVoid(c.writeLock.acquire())     # free in the common case: no suspension
    try:
      let bytes = new(string)
      bytes[] = data
      awaitFairVoid(c.transport.boundedWrite(bytes, c.readMs, c.waits))
    finally: c.writeLock.release()
  if fair: yieldSlice()

proc plaintextRead(c: Conn): Future[string] {.async.} =
  var buf = newStringUninit(naviReadBufSize)   # overwritten by readOnce then setLen(n): no zero-fill
  var n = 0
  try:
    n = await c.reader.readOnce(addr buf[0], buf.len)
  except AsyncStreamError:
    n = 0  # remote closed mid-stream; treat as EOF for the parser
  buf.setLen(n)
  result = buf

proc rearm*(c: var Conn, readMs = 0, totalMs = 0) =
  ## Re-apply the current config's read timeout to a connection taken from the idle
  ## pool, so a reused connection honors navi's live-config contract rather than the
  ## value it was opened with (issue #360). `totalMs` is accepted for signature parity
  ## with the sync backend but ignored: the chronos entry's outer `guard` enforces the
  ## whole-request deadline, so there is no per-conn deadline to re-arm here.
  discard totalMs
  c.readMs = readMs

proc closedCleanly*(c: Conn): bool =
  ## Whether this connection was ended on purpose. Over TLS true until a read sees the
  ## transport die without a close_notify (issue #426). In cleartext, where a bare FIN is
  ## all there is, only a reset or another error is not (issue #522). The engine consults
  ## it, once the stream has ended, before accepting a body that is delimited by the
  ## close itself.
  when defined(ssl):
    if not c.tls.isNil: return c.tls.closedCleanly()
  case c.waits.ended
  of weNone: not c.transport.endedByReset()
  of weClosed: true
  of weReset: false

proc startRead(c: Conn): Future[string] =
  ## Begin one read, resuming the one a previous `recvWithin` parked rather than
  ## starting a second read on the same transport (which would race it for the bytes).
  if not c.parked.isNil and not c.parked.fut.isNil:
    result = c.parked.fut
    c.parked.fut = nil
    return
  when defined(ssl):
    if not c.tls.isNil:
      return c.tls.readSome()
  plaintextRead(c)

proc isOpen*(c: Conn): bool =
  ## False once the connection was closed or shut down, by whoever did it.
  when defined(ssl):
    if not c.tls.isNil: return c.tls.isOpen
  not c.transport.isNil and not c.transport.closed

proc quiet*(c: Conn): bool {.raises: [].} =
  ## Whether an idle connection is open with nothing waiting to be read, so that the
  ## next response on it can only be the answer to the next request (see `Pool`).
  if not c.isOpen or (not c.parked.isNil and not c.parked.fut.isNil): return false
  when defined(ssl):
    if not c.tls.isNil: return c.tls.quiet()
  c.transport.waiting() == inNothing

proc checkOurClose(c: Conn, read: string) =
  ## Raise if a write that timed out is what has ended the stream. Its close wakes the read
  ## first, for which it is no more than an end that the peer might have made.
  if read.len == 0 and c.waits.stalledMs > 0:
    raise newException(response.TimeoutError, writeTimeoutMsg(c.waits.stalledMs))

proc recvSome*(c: Conn): Future[string] {.async.} =
  ## One chunk; "" means the peer closed. Bounded by `readMs` (the per-read stall
  ## timeout) when set; on expiry the read is cancelled and TimeoutError is raised
  ## (terminal: the caller tears the connection down). It does not run while the peer is
  ## still taking an upload (see `ReadLimit`). A read parked by an earlier
  ## `recvWithin` is resumed here, so its bytes reach this caller instead of being lost.
  ##
  ## A read that completes without parking (the peer keeps the socket readable, and
  ## chronos 4.4's transport `fastRead` reads straight off it) never returns to the
  ## event loop on its own, so a saturated download would
  ## starve every other task on it; `yieldSlice` bounds that run (#462). The yield
  ## comes before the read starts, so a cancellation landing on it loses no bytes.
  yieldSlice()
  let readFut = c.startRead()
  let parks = not readFut.finished()
  if c.readMs > 0 and not readFut.finished():
    let fd = SocketHandle(c.transport.fd)
    var limit = unsent.startRead(c.waits, fd, c.readMs)
    try:
      while not await readFut.withinMs(limit.waitMs):
        if limit.expired(c.waits, fd):
          raise newException(response.TimeoutError, readTimeoutMsg(c.readMs))
    except CatchableError as e:            # expired, or this task was cancelled
      await noCancel readFut.cancelAndWait()
      raise e
  result = await readFut
  c.checkOurClose(result)
  if parks: sliceRestart()       # the read waited on the loop: a fresh slice

proc recvKept*(c: Conn): Future[string] {.async.} =
  ## `recvSome` without its limit, for a caller that keeps the read over several waits and
  ## puts the limit on those (`readLimit`, `readExpired`).
  yieldSlice()
  let readFut = c.startRead()
  let parks = not readFut.finished
  result = await readFut
  c.checkOurClose(result)
  if parks: sliceRestart()

proc readLimit*(c: Conn): ReadLimit = unsent.startRead(c.waits, SocketHandle(c.transport.fd), c.readMs)

proc readExpired*(c: Conn, limit: var ReadLimit): bool =
  limit.expired(c.waits, SocketHandle(c.transport.fd))

proc readMs*(c: Conn): int = c.readMs

proc recvWithin*(c: Conn, ms: int): Future[tuple[timedOut: bool, data: string]] {.async.} =
  ## A bounded read that leaves the connection usable when it expires: waits at most
  ## `ms` for a chunk, otherwise reports `timedOut` with the read PARKED rather than
  ## cancelled. The `Expect: 100-continue` gate uses it to wait for the interim
  ## response and then keep reading the same connection, which a plain `recvSome` +
  ## read timeout cannot do (that one is terminal).
  ##
  ## `withTimeout` is deliberately not used: it cancels the loser, and a cancelled
  ## `readOnce` (or a cancelled OpenSSL pump mid-`feedIn`) can drop bytes it had
  ## already taken off the transport, desyncing the response that follows. `race`
  ## leaves both futures alone, so the unfinished read is parked intact and the next
  ## read resumes it.
  if ms <= 0: return (true, "")
  let readFut = c.startRead()
  let timer = sleepAsync(ms.milliseconds)
  discard await race(readFut, timer)
  if not readFut.finished():
    if not c.parked.isNil: c.parked.fut = readFut
    return (true, "")
  timer.cancelSoon()               # the loser: drop it from the timer heap
  let data = await readFut
  c.checkOurClose(data)
  return (false, data)

proc discardParked(c: Conn) =
  ## Retire a parked read on teardown: nobody will await it, so cancel it rather
  ## than leave an in-flight future on a transport that is about to be freed.
  if c.parked.isNil or c.parked.fut.isNil: return
  let fut = c.parked.fut
  c.parked.fut = nil
  if not fut.finished(): fut.cancelSoon()

proc gracefulShutdown*(transport: StreamTransport) {.async.} =
  ## Send FIN before the socket is closed, so bytes already written are delivered
  ## ahead of the close. chronos's `closeWait` calls `closesocket` straight away,
  ## and on Windows a socket closed that way can drop the last write on the floor
  ## (a WebSocket close frame written right before `close` arrived at the peer as a
  ## bare EOF); Microsoft's own guidance is to `shutdown` first, which is what the
  ## asyncdispatch client's `shutdownConn` already does. Best effort and bounded:
  ## a peer that never drains its receive buffer must not turn `close` into a hang.
  ## `noCancel`, as in `ChronosTls.close`: a cancellation caught here would be lost.
  if transport.isNil: return
  try:
    discard await noCancel withTimeout(transport.shutdownWait(),
                                       shutdownGraceMs.milliseconds)
  except CatchableError: discard          # already reset / closed: nothing to flush

proc close*(c: Conn): Future[void] {.async.} =
  c.discardParked()
  when defined(ssl):
    if not c.tls.isNil:
      await c.tls.close()   # frees the SSL (and its BIOs) and the transport
      return
  if not c.writer.isNil: await c.writer.closeWait()
  if c.waits.isNil or c.waits.queued == 0:   # see `ChronosTls.close`
    await gracefulShutdown(c.transport)
  if not c.reader.isNil: await c.reader.closeWait()
  if not c.transport.isNil: await c.transport.closeWait()

proc closeSync*(c: Conn) =
  ## Synchronous close, for a destructor that cannot `await` (an abandoned
  ## streaming handle reclaimed by GC). chronos's non-`Wait` `close` initiates
  ## teardown and returns; the event loop frees the resources afterwards.
  c.discardParked()
  when defined(ssl):
    if not c.tls.isNil:
      c.tls.closeSync()
      return
  if not c.writer.isNil: c.writer.close()
  if not c.reader.isNil: c.reader.close()
  if not c.transport.isNil: c.transport.close()

proc takenBytes*(c: Conn): int =
  ## What the peer has taken of everything sent so far.
  when defined(ssl):
    if not c.tls.isNil: return c.tls.takenBytes
  look(c.waits, SocketHandle(c.transport.fd)).taken

proc peerBusy*(c: Conn, last: var int): bool =
  ## See `busyPeer`. `last` starts as `takenBytes`.
  when defined(ssl):
    if not c.tls.isNil: return c.tls.peerBusy(last)
  busyPeer(last, c.waits, SocketHandle(c.transport.fd), c.waits.queued > 0)

proc shutdownConn*(c: Conn) =
  ## Initiate transport close without awaiting, to unblock a reader parked on a
  ## pending read (used by the h2 mux's `close`); the reader then observes EOF.
  when defined(ssl):
    if not c.tls.isNil:
      c.tls.shutdownTransport(); return
  if not c.transport.isNil: c.transport.close()

proc sleep*(ms: int): Future[void] {.async.} =
  await sleepAsync(ms.milliseconds)
