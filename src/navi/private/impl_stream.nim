## Streaming downloads: the async pull-based StreamResponse handle.
## `include`d (transitively, via impl_common) by the asyncdispatch and chronos
## backends; shares their imports, the `Navi`/`Conn`/`H2Mux` types, and `await`.
## Not a standalone module.

# --- Streaming downloads (pull-based handle) ---

type
  StreamKind = enum skH1, skH2, skH3
  StreamResponseObj = object
    ## The response of a streaming request: status/headers are available
    ## immediately while the body is drained on demand. Holds either a checked-out
    ## http/1.1 connection (removed from the pool) or an open stream on the shared
    ## h2 mux, until `drain` finishes it or `close` disposes it.
    resp: Response             ## header snapshot (status/headers; empty body)
    client: Navi
    key: string                ## origin key, for returning an h1 connection to the pool
    decompress: bool
    cap: int
    cancel: CancelToken
    deadline: MonoTime         ## absolute whole-exchange deadline (from totalMs),
                               ## persisted across body reads for sync parity; see
                               ## `bounded`
    bounded: bool              ## whether `deadline` is active (totalMs configured)
    phase: StreamPhase         ## spOpen -> spDrained (body fully read) or spClosed
                               ## (disposed without draining); see StreamPhase
    guard: StreamGuard         ## closes/resets if the handle is dropped before
                               ## drain/close (see navi/private/streamguard)
    capped: CappedDecoder      ## h1/h3 decode + size-cap state carried across
                               ## readChunk calls (h2 keeps its decoder in the mux)
    up: StreamUpload           ## the request body, sent by its own task while the
                               ## response is read; nil when it went out with the
                               ## request, or the h2 mux sends it (see impl_upload)
    case kind: StreamKind
    of skH1:
      transport: Conn          ## the checked-out http/1.1 connection
      parser: H1Parser
    of skH2:
      mux: H2Mux               ## the shared connection (stays live for reuse)
      stream: H2Stream         ## our stream on it
    of skH3:
      when defined(naviHttp3):
        qc: QuicConn      ## the shared h3 connection (stays live for reuse)
        h3sid: int64           ## our QUIC stream on it
      else: discard
  StreamResponse* = ref StreamResponseObj

proc close*(sr: StreamResponse): Future[void] {.async.} =
  ## Dispose a streaming handle whose body will not be fully drained: closes the
  ## http/1.1 connection (a partially-read response cannot be pooled) or resets the
  ## h2 stream (the shared connection stays up). A request body still being sent stops,
  ## and the server sees it cut short. Idempotent; a no-op once drained.
  if sr.phase != spOpen: return
  sr.phase = spClosed
  stop(sr.up)                         # a request body still being sent stops here, and
                                      # the teardown below cuts it short on the wire
  disarm(sr.guard)                    # we do the awaitable teardown ourselves
  case sr.kind
  of skH1: await closeExchange(sr.transport, sr.up)
  of skH2: sr.mux.dropStream(sr.stream)
  of skH3:
    when defined(naviHttp3): sr.qc.freeStream(sr.h3sid)  # STOP_SENDING; conn stays up
    else: discard

proc status*(sr: StreamResponse): int = sr.resp.status
  ## The response status code, available before the body is drained.
proc reason*(sr: StreamResponse): string = sr.resp.reason
proc httpVersion*(sr: StreamResponse): string = sr.resp.httpVersion
proc headers*(sr: StreamResponse): Headers = sr.resp.headers
proc ok*(sr: StreamResponse): bool = sr.resp.ok
  ## Whether the status is 2xx (checked by the caller; the pull API never throws).
proc trailers*(sr: StreamResponse): Headers = sr.resp.trailers
  ## The trailer fields that followed the body: empty until the body has been read to its
  ## end, and after an error or an early `close`. Kept apart from `headers`, and passed on
  ## as received, so a trailer named like a header has no effect on the response.
proc bodySent*(sr: StreamResponse): bool =
  ## Whether the whole request body, trailers included, was handed to the transport.
  ## False while the upload is still running, and it stays false when the upload was cut
  ## short: the response ended first, the body producer failed, or the handle was
  ## closed. A complete response does not imply a complete upload, so a caller that
  ## records what it forwarded checks this once the response has ended. True for a
  ## request without a body.
  if sr.kind == skH2: sr.mux.requestSent(sr.stream)
  else: sr.up == nil or sr.up.sent

# The guards that dispose of a handle's transport if it is dropped without drain/close.
# A proc for each, so that the closure captures what it is given and not the handle. The
# work is left to the event loop (`runSoon`): the garbage collector may be what drops the
# handle, and it cannot have a mux or a selector change under it.

proc connGuard(conn: Conn, up: StreamUpload): StreamGuard =
  newStreamGuard(proc() {.gcsafe, raises: [].} =
    runSoon(proc() {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        stop(up)
        try: conn.closeSync()
        except Exception: discard))

proc muxGuard(mux: H2Mux, stream: H2Stream, up: StreamUpload): StreamGuard =
  newStreamGuard(proc() {.gcsafe, raises: [].} =
    runSoon(proc() {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        stop(up)
        try: mux.dropStream(stream)
        except Exception: discard))

when defined(naviHttp3):
  proc quicGuard(qc: QuicConn, sid: int64, up: StreamUpload): StreamGuard =
    newStreamGuard(proc() {.gcsafe, raises: [].} =
      runSoon(proc() {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          stop(up)
          try: qc.freeStream(sid)
          except Exception: discard))

proc raiseUpload(up: StreamUpload, e: ref CatchableError) {.noreturn,
                                                           raises: [CatchableError].} =
  ## Re-raise a failure of the response side, or the upload failure that caused it. A
  ## cancellation of the caller's own await always goes through untouched.
  when declared(CancelledError):
    if e of CancelledError: raise e
  if up.failure != nil: raise up.failure
  raise e

proc h1OpenDuplex(conn: Conn, req: Request, up: StreamUpload, readMs: int):
    Future[H1Parser] {.async.} =
  ## Send the head, start the upload task, and read up to the end of the response
  ## headers. The duplex counterpart of the engine's `h1SendAndReadHeaders`, which
  ## writes the whole body before it reads anything. Raises like it does.
  let chunked = up.producer != nil or up.bodyStream != nil or req.trailers.len > 0 or
                up.trailersAtEnd != nil
  let gated = req.expectContinueMs > 0 and req.sendsExpectContinue()
  var parser = initH1Parser(true, req.verb == HEAD)
  let head = serializeHead(req, chunked, gated, conn.proxyAuth)   # (may refuse, too)
  try:
    await sendAll(conn, head)
  except CatchableError as e:
    when declared(CancelledError):
      if e of CancelledError: raise e
    if e of TimeoutError: raise
    throwIfCancelled(req.abort)
    raise newException(KeepAliveRaceError,
      "navi: http/1.1 send failed before any response: " & e.msg)
  let hungUp = gated and h1AwaitExpect(conn, parser, req.expectContinueMs)
  if parser.headersReady or parser.finished:
    # Answered without a 100: the server does not want the body. It may still wait for
    # it, so this connection must not carry another request (see `markBodySkipped`).
    parser.markBodySkipped()
    stop(up)
  elif hungUp:
    stop(up)        # nobody to send it to: the producer stays untouched, for a replay
  else:
    let task = h1Upload(conn, up, chunked)
    if not task.finished: up.task = task
    spawnTask(task)
  let side = H1Side(conn: conn, up: up, readMs: readMs)
  while not hungUp and not parser.headersReady and not parser.finished:
    let chunk = await recvSome(side)
    if chunk.len == 0: parser.eof(); break
    parser.feed(chunk)
  if not parser.headersReady and not parser.finished:
    if up.failure != nil: raise up.failure
    if parser.responseBegan:
      raise newException(IOError,
        "navi: http/1.1 connection closed after an interim response")
    raise newException(KeepAliveRaceError,
      "navi: http/1.1 connection closed before response")
  return parser

proc openH1(client: Navi, conn: Conn, req: Request, up: StreamUpload,
            origin: string): Future[StreamResponse] {.async.} =
  ## Run the open phase on an http/1.1 connection, which it closes on any failure.
  let decompress = client.config.wantsDecompress
  let cap = client.config.maxResponseBytes
  let hook = onAbort(req.abort, (stop(up); shutdownConn(conn)))
  defer: req.abort.disarmHook(hook)
  try:
    throwIfCancelled(req.abort)
    var parser: H1Parser
    if up != nil: parser = await h1OpenDuplex(conn, req, up, client.config.readMs)
    else: parser = h1SendAndReadHeaders(conn, req, true)
    return StreamResponse(kind: skH1, transport: conn, parser: parser,
      guard: connGuard(conn, up),
      resp: parser.toResponse(), client: client, key: origin, up: up,
      decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
  except CatchableError as e:
    stop(up)
    await closeExchange(conn, up)          # nothing else knows of it
    raiseCancellation(e)
    throwIfCancelled(req.abort)
    raiseUpload(up, e)

proc openH2(client: Navi, mux: H2Mux, req: Request, up: StreamUpload,
            origin: string): Future[StreamResponse] {.async.} =
  ## Run the open phase on a stream of a shared h2 connection. A body that is there
  ## (`up` is nil) is the mux's to send.
  let decompress = client.config.wantsDecompress
  let cap = client.config.maxResponseBytes
  throwIfCancelled(req.abort)
  let stream =
    if up == nil: mux.openRequest(h2HeaderList(req), req.body, h2TrailerList(req), cap = cap)
    else: mux.openRequest(h2HeaderList(req), "", produced = true, cap = cap)
  if up != nil:
    up.stream = stream
    spawnTask(h2Upload(mux, up))
  let hook = if up == nil: 0 else: onAbort(req.abort, stop(up))
  defer: req.abort.disarmHook(hook)
  try:
    await mux.awaitHeaders(stream, req.abort)
  except CatchableError as e:
    stop(up)
    raiseUpload(up, e)
  return StreamResponse(kind: skH2, mux: mux, stream: stream,
    guard: muxGuard(mux, stream, up),
    resp: toResponse(stream.respSnapshot), client: client, key: origin, up: up,
    decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))

proc openStreamConn(client: Navi, req: Request,
                    source: StreamSource): Future[StreamResponse] {.async.} =
  ## Send one request and read its headers, returning a handle with the body
  ## pending: multiplexed over a shared h2 connection when available/negotiable,
  ## otherwise a pooled http/1.1 connection. Mirrors `transport`, but stops at the
  ## response headers. Does not throw on non-2xx. `applyProxy` must have run on `req`.
  ##
  ## A produced body (`producer`, or a sync `bodyStream`) is sent once. A failed attempt
  ## moves on to another connection only if its producer was never asked for a chunk.
  let origin = connKey(client.config, req.url)   # the bare origin whenever h3 is allowed
  let produced = source.producer != nil or req.bodyStream != nil or
                 source.trailersAtEnd != nil
  proc upload(needed: bool): StreamUpload =
    if needed: newUpload(req, source) else: nil
  proc replayable(up: StreamUpload): bool =
    up == nil or isReplayable(req) or not up.pulled
  # On http/1.1 a small buffered body goes out in one write with the head. Anything
  # larger, or produced, is sent while the response is read: a server that answers as it
  # reads would otherwise stop reading once nobody takes its answer. So is any body on
  # h2 and h3, where flow control may hold it up; the h2 mux does it for a buffered one.
  let h1Duplex = produced or req.body.len > h1CoalesceSize
  let wantH2 = client.config.wantsH2 and req.url.isTls
  client.pruneDeadMuxes()          # evict muxes that died since the last request (#312)

  when defined(naviHttp3):
    # Stream over HTTP/3 when the origin has advertised h3 (Alt-Svc). Mirrors the
    # buffered h3Transport path: submit on the shared connection, read headers,
    # return a handle whose readChunk pulls the body incrementally. A QUIC failure
    # falls through to h2/h1 under the same discipline as the buffered leg (#378):
    # a bare `QuicError` is provably pre-submit and may fall back for any method,
    # while a `QuicSubmittedError` (raised by `awaitHeaders` once the stream is on
    # the wire) only falls back when the request is replayable and idempotent --
    # otherwise a submitted-then-reset POST would be silently re-sent over h2/h1.
    if client.config.wantsH3 and req.url.isTls and client.config.tls.h3TlsUsable and
       client.config.allowsH3(req.url):
      let ep = client.altSvc.h3Endpoint("https", req.url.host, req.url.port)
      if ep.isSome:
        let up = upload(produced or req.body.len > 0 or req.trailers.len > 0)
        try:
          let qc = await client.getH3Conn(origin, ep.get, req)
          var fwd: seq[(string, string)]
          for k, v in req.headers:
            let lk = k.toLowerAscii
            if lk notin h3SkipHeaders: fwd.add((lk, v))
          let sid =
            if up == nil:
              qc.submitStream($req.verb, req.url.requestTarget, fwd, "")
            else: qc.submitUpload($req.verb, req.url.requestTarget, fwd)
          if sid >= 0:
            let hook = onAbort(req.abort, (stop(up); qc.freeStream(sid)))
            defer: req.abort.disarmHook(hook)
            if up != nil: spawnTask(h3Upload(qc, sid, up))
            try:
              let (status, hdrs) = await qc.awaitHeaders(sid)
              return StreamResponse(kind: skH3, qc: qc, h3sid: sid,
                guard: quicGuard(qc, sid, up),
                resp: initResponse(status, "", "HTTP/3", initHeaders(hdrs), ""),
                client: client, key: origin, up: up,
                decompress: client.config.wantsDecompress,
                cap: client.config.maxResponseBytes,
                capped: initCappedDecoder(client.config.wantsDecompress,
                                          client.config.maxResponseBytes))
            except CatchableError as e:            # header wait failed or was cancelled
              stop(up)                             # (e.g. timeout): free the submitted
              qc.freeStream(sid)                   # stream so it isn't left on the wire
              raiseUpload(up, e)
        except QuicError as e:
          throwIfCancelled(req.abort)
          if client.h3conns.getOrDefault(origin, nil) != nil and
             not client.h3conns[origin].alive:
            client.h3conns.del(origin)     # drop a dead connection either way
          # Only then decide whether this request may be replayed on h2/h1: the
          # eviction above is connection hygiene and has to happen even when the
          # error propagates.
          if not replayable(up): raise
          if not mayFallBackFromH3(req, e of QuicSubmittedError): raise

  if wantH2:
    # A reused mux can be torn down before headers arrive (keep-alive race /
    # provably-unprocessed). streamOpen has no outer retry loop, so -- like the buffered
    # transportInner -- this in-place fall-through is the ONLY replay: fall through to a
    # fresh connection when the error class is replayable AND this request may be
    # replayed; otherwise the caller sees it. Only the race/unprocessed classes fall
    # through, so a cancellation or a post-header error still propagates. On a replayable
    # error, re-enter the lookup once (via `resolveReusableMux`) to coalesce onto a
    # concurrent racer's fresh connect rather than each racer opening its own.
    var attempted = false
    while true:
      let mux = await client.resolveReusableMux(origin, req.abort)
      if mux == nil: break           # no live/pending mux (or it turned out h1): fall through
      mux.applyKeepAlive(client.config.h2KeepAliveMs)   # adopt the CURRENT keepalive
      # (as the buffered path does): `timeouts.h2KeepAlive` is live configuration, and
      # on an SSE connection -- which has no read bound at all -- the PING is the only
      # dark-peer detector, so a change has to reach a connection already up (#466).
      let up = upload(produced)
      try:
        return await client.openH2(mux, req, up, origin)
      except CatchableError as e:
        if not (isReplayClassError(e) and replayable(up) and
                replayableAfterError(req, e)): raise
        if attempted: break          # already retried once: stop coalescing, go fresh
        attempted = true             # loop once more through resolveReusableMux

  for dead in reapExpired(client.pool):    # close idle connections past idleConnTimeout
    await close(dead.transport)            # (the buffered path reaps too; issue #313)
  var (found, pc) = popIdle(client.pool, origin)
  if found:
    # A pooled connection adopts the CURRENT config's read timeout, not the one it was
    # opened with (issue #360, which fixed only the buffered path). It matters here
    # because the pool is shared with an `sse()` stream's config-carrying view (#466):
    # without this, an SSE read on a connection the caller opened would inherit the
    # caller's read timeout -- which SSE deliberately turns off -- and, the other way
    # round, the caller's next streamed request on a connection the SSE stream pooled
    # would inherit the stream's. The whole-request deadline is enforced by `stream`'s
    # own `guard`/`deadline`, so only `readMs` is re-armed.
    rearm(pc.transport, client.config.readMs)
    let up = upload(h1Duplex)
    try:
      return await client.openH1(pc.transport, req, up, origin)
    except CatchableError as e:
      raiseCancellation(e)
      throwIfCancelled(req.abort)
      # Open a fresh connection only when replay is safe (the same predicate as the
      # buffered path; matching Go net/http / RFC 9110 9.2.2): an idempotent method, a
      # proven-unprocessed error, or an Idempotency-Key-vouched keep-alive race. A
      # non-idempotent method without a key -- e.g. api.stream(POST, ...) whose pooled
      # connection dropped before any response -- is NOT replayed (it may already have
      # been processed); a non-rewindable streamed body is never re-sent. streamOpen has
      # no outer retry loop, so this in-place fall-through is the only replay.
      if not (replayable(up) and replayableAfterError(req, e)): raise

  throwIfCancelled(req.abort)
  let (conn, mux) = await client.openFreshConn(req, origin, wantH2)
  if mux != nil: return await client.openH2(mux, req, upload(produced), origin)
  return await client.openH1(conn, req, upload(h1Duplex), origin)

proc streamOpen(client: Navi, req: Request, source: StreamSource,
                abort: CancelToken): Future[StreamResponse] {.async.} =
  ## The OPEN phase of `stream`: perform the request, follow redirects and digest
  ## auth to the final response, and return the handle with its body pending. This
  ## is what `stream` wraps in `guard(totalMs, ...)` so connect + response headers +
  ## every redirect/digest hop stay within the total deadline (the buffered path
  ## bounds the same span via `guard` in `request`; the async backends' `connect`
  ## `discard totalMs` precisely because callers wrap with this outer guard).
  ##
  ## A produced body can be sent once. A redirect that carries the body on (307/308), or
  ## a digest challenge, is followed only when the producer was never asked for a chunk
  ## (an `Expect: 100-continue` upload the server answered first); otherwise the 3xx/401
  ## is returned as is, like the buffered path does (#295).
  var rreq = req
  rreq.abort = abort
  var source = source
  let digestOrigin = originKey(rreq.url)   # digest creds only for this origin
  var hops = 0
  let limit = client.config.redirectLimit
  while true:
    throwIfCancelled(source.cancel)
    validateRequest(rreq)             # reject CR/LF in the host, target or any field
    applyCookies(client.jar, rreq)
    rreq.applyProxy(resolveProxy(client.config, rreq.url))
    let handle = await openStreamConn(client, rreq, source)
    handle.cancel = source.cancel
    handle.resp.trailers = initHeaders()   # they may be in already; see `trailers`
    if abort.cancelled:                    # nobody is left to take the handle
      await handle.close()
      throwIfCancelled(abort)
    let up = handle.up
    when defined(naviHttp3):                       # learn h3 from a streamed response
      client.recordAltSvc(rreq, handle.resp)        # too; the cache is the caller's, so
                                                    # an SSE stream's own response teaches
                                                    # the client (#466)
    storeCookies(client.jar, rreq.url, handle.resp)
    let mayResend = up == nil or isReplayable(rreq) or not up.pulled
    # Origin check keeps digest credentials from being answered to a cross-origin
    # redirect target (redirectRequest strips Authorization on a cross-origin hop,
    # so without it the "no authorization header" test would pass and digest would
    # bypass that protection); mirrors the buffered path's maybeDigest.
    if handle.status == 401 and mayResend and client.config.auth.kind == akDigest and
       originKey(rreq.url) == digestOrigin and
       not rreq.headers.contains("authorization"):
      let chal = bestChallenge(handle.headers.getAll("www-authenticate"))
      if chal.isSome:
        let auth = digestAuthHeader(client.config.auth.user, client.config.auth.pass,
                                    $rreq.verb, rreq.url.requestTarget, chal.get)
        if auth.len > 0:
          await handle.close()
          rreq.headers["authorization"] = auth
          continue
    let location = handle.headers.get("location")
    let keepsBody = preservesBody(handle.status, rreq.verb)
    if shouldFollowRedirect(handle.status, hops, limit, location) and
       (mayResend or not keepsBody):
      await handle.close()
      if not keepsBody:
        source.producer = nil
        source.trailersAtEnd = nil
      rreq = redirectRequest(rreq, handle.status, location)
      inc hops
    else:
      return handle

proc openWithin(client: Navi, openMs: int, verb: HttpVerb, target: string,
                headers: Headers, params: seq[(string, string)], cancel: CancelToken,
                body = ResolvedBody(), trailers = initHeaders(),
                source = StreamSource()): Future[StreamResponse] {.async.} =
  ## `streamOpen`, given up after `openMs` (0: no limit) or on `cancel`. What was open or
  ## being uploaded by then is taken down.
  var req = buildRequest(client.config, verb, target, headers, body, params = params,
                         trailers = trailers)
  if source.producer != nil or source.trailersAtEnd != nil:
    req.hasStreamedBody = true   # non-replayable: pulled once, cannot rewind
  var source = source
  source.cancel = cancel
  let abort = newAbort(openMs, cancel)
  return await guard(openMs, streamOpen(client, req, source, abort), cancel, abort)

proc streamResolved(client: Navi, verb: HttpVerb, target: string, headers: Headers,
                    params: seq[(string, string)], cancel: CancelToken,
                    body: ResolvedBody, trailers: Headers,
                    trailersAtEnd: TrailerProducer,
                    asyncStream: AsyncBodyProducer = nil): Future[StreamResponse]
                    {.async.} =
  ## `stream` with its body argument resolved, as `requestResolved` is to `request`.
  let totalMs = client.config.totalMs
  # The whole-exchange deadline starts before the open, so the open and the body
  # reads share ONE total budget, just as sync's Conn.deadline (set at connect)
  # persists from connect through the body.
  let deadline = deadlineAfter(totalMs)
  let source = StreamSource(producer: asyncStream, trailersAtEnd: trailersAtEnd,
                            deadline: deadline, bounded: totalMs > 0)
  let handle = await client.openWithin(totalMs, verb, target, headers, params, cancel,
                                       body, trailers, source)
  handle.deadline = deadline
  handle.bounded = totalMs > 0
  return handle

proc stream*[B](client: Navi, verb: HttpVerb, target: string,
                headers = initHeaders(), params: seq[(string, string)] = @[],
                cancel: CancelToken = nil, body: B = "",
                trailers = initHeaders(),
                trailersAtEnd: TrailerProducer = nil): Future[StreamResponse] =
  ## Open a streaming response: perform the request, follow redirects and digest
  ## auth to the final response, and return a handle whose status/headers are
  ## available immediately while the body streams on demand via `each`/`drain`.
  ##
  ## Unlike `request`, this does NOT throw on a non-2xx status (inspect `status`),
  ## and middleware is not applied. Redirect/digest hops are closed. Consume the
  ## returned handle with `each`/`drain`, or `close` it to skip the body.
  ##
  ## `body` is dispatched by type as in `request`. A `BodyProducer`, `BodyIterator` or
  ## `AsyncBodyProducer` streams the upload **in full duplex**: the handle is returned
  ## as soon as the response headers arrive, which may be before the upload has ended,
  ## and the upload goes on in the background while the response is read. Both ways have
  ## backpressure: the producer is asked for a chunk only once the previous one has gone
  ## out, and the response is read only as fast as it is consumed.
  ##
  ## * A response that ends first ends the exchange: the rest of the upload is
  ##   cancelled and `bodySent` stays false. The same goes for a server that answers and
  ##   closes the connection. If it closes with some of the body unread, the connection is
  ##   reset, and what had not arrived of the answer by then is lost.
  ## * A failing producer fails the exchange: its error is raised from here or from the
  ##   next read, and the server sees an aborted request, never a complete one.
  ## * `close`, `cancel` and `timeouts.total` stop the upload too. On chronos the
  ##   producer's pending chunk is cancelled; asyncdispatch cannot cancel, so there it is
  ##   ignored when it arrives. Close the handle rather than drop it: a producer written
  ##   in the proc that holds the handle keeps it alive.
  ## * A producer cannot rewind, so a request it has started is never sent twice: a
  ##   307/308 or a digest challenge is returned as is.
  ##
  ## `trailers` are sent after the body. `trailersAtEnd` is asked for more of them once
  ## the body has ended, for a caller that does not know them earlier.
  ##
  ## `totalMs` bounds the OPEN phase (connect + TLS + request + response headers,
  ## across every redirect/digest hop) via `guard`, consistent with the buffered
  ## `request` path, and then -- matching the sync backend's absolute `Conn`
  ## deadline -- continues to bound the body reads: the same total budget is an
  ## absolute wall-clock deadline on the returned handle that `readChunk`/`drain`
  ## enforce, so a wedged peer cannot stall the body forever either. `cancel` ends the
  ## open and any body read, with `RequestCancelledError`, for as long as the handle is
  ## in use.
  ##
  ## The verb-named sugar `api.stream.get(target)` (and the six other verbs) forwards
  ## here; this verb-as-argument form is the full-control layer, as `request` is to
  ## the buffered verb helpers.
  when B is AsyncBodyProducer:
    streamResolved(client, verb, target, headers, params, cancel, ResolvedBody(),
                   trailers, trailersAtEnd, body)
  else:
    streamResolved(client, verb, target, headers, params, cancel, toBody(body),
                   trailers, trailersAtEnd)

const lastWriteMs = 1_000
  ## How long a response that has ended waits for the last write of its request.

proc remainingMs(sr: StreamResponse): int =
  ## Milliseconds left on the whole-exchange deadline for a body read; a positive
  ## value to guard the read by, or <= 0 once the budget is spent (the caller raises
  ## TimeoutError). `int.high` when unbounded (no totalMs), meaning "do not bound".
  if not sr.bounded: return int.high
  result = (sr.deadline - getMonoTime()).inMilliseconds.int
  if result <= 0: result = 0    # spent; the caller turns this into a timeout

proc settle(sr: StreamResponse): Future[bool] {.async.} =
  ## The response has ended: end the upload with it. True when the whole request went
  ## out, so an http/1.1 connection may be reused; false leaves it with a request cut
  ## short, which only closing it can end.
  ##
  ## The write of the last bytes can be reported done well after the response they
  ## provoked (Windows completes the two in either order), so one in flight is waited
  ## for. It is not done within `lastWriteMs` only if the server answered without reading
  ## the whole request, and then the request did not go out.
  if sr.up == nil: return true
  if sr.up.ending and not sr.up.sent and sr.up.task != nil:
    var patience = lastWriteMs
    if sr.bounded: patience = clamp(sr.remainingMs() div 2, 1, patience)
    discard await sr.up.task.settlesWithin(patience)
  stop(sr.up)
  return sr.up.sent

proc checkUpload(sr: StreamResponse) =
  ## Raise the upload's error once the response has ended. Its connection was shut down
  ## to cut the request short, which a response delimited by the end of the connection
  ## takes for its regular end.
  if sr.up.failure != nil: raise sr.up.failure

proc h1Side(sr: StreamResponse): H1Side =
  H1Side(conn: sr.transport, up: sr.up, readMs: sr.client.config.readMs)

proc readChunkRaw(sr: StreamResponse): Future[string] {.async.} =
  ## Pull the next decoded body chunk, or "" once the body is fully read. At end an
  ## h1 connection is returned to the pool (or closed) and an h2 stream is dropped
  ## on the shared connection, and the guard is disarmed; a cap breach or h2 reset
  ## closes/drops and reraises. The guard stays armed across the incremental reads,
  ## so a handle dropped before EOF is still cleaned up by it.
  if sr.phase != spOpen: return ""
  case sr.kind
  of skH2:
    try:
      result = await sr.mux.readChunk(sr.stream)
      if result.len == 0:                 # stream ended; readChunk dropped it
        sr.phase = spDrained
        disarm(sr.guard)
        stop(sr.up)
        sr.resp.trailers = initHeaders(sr.stream.trailers)
    except CatchableError as e:
      if sr.phase == spOpen: sr.phase = spDrained
      stop(sr.up)
      disarm(sr.guard)                    # readChunk dropped the stream; mux stays up
      raiseUpload(sr.up, e)
  of skH1:
    try:
      result = h1ReadChunk(sr.h1Side, sr.parser, sr.capped)
      if result.len == 0:                 # end of body: we own the teardown now
        sr.phase = spDrained
        disarm(sr.guard)
        let whole = await sr.settle()
        if not sr.client.poolIdle(sr.key, sr.transport,
                                  whole and sr.parser.keepAliveAfter()):
          await closeExchange(sr.transport, sr.up)
        sr.checkUpload()
        sr.resp.trailers = sr.parser.trailers
    except CatchableError as e:
      if sr.phase == spOpen: sr.phase = spDrained
      stop(sr.up)
      disarm(sr.guard)
      await closeExchange(sr.transport, sr.up)
      raiseUpload(sr.up, e)
  of skH3:
    when defined(naviHttp3):
      # h3 body arrives raw; apply the same streamed decode + size-cap as h1, then
      # free the stream at EOF (a reset surfaces as an error). The mux stays live.
      try:
        while true:
          let raw = await sr.qc.readStreamBody(sr.h3sid)
          if raw.len == 0:                # EOF
            sr.phase = spDrained
            if sr.up != nil and sr.qc.uploadSent(sr.h3sid): sr.up.sent = true
            stop(sr.up)
            disarm(sr.guard)
            let wasReset = sr.qc.streamWasReset(sr.h3sid)
            let tooLarge = sr.qc.streamTooLarge(sr.h3sid)          # before freeStream
            let lengthBad = sr.qc.streamLengthMismatch(sr.h3sid)  # before freeStream
            let trailers = sr.qc.streamTrailers(sr.h3sid)         # before freeStream
            sr.qc.freeStream(sr.h3sid)
            if tooLarge:
              raise newException(ResponseTooLargeError,
                "navi: response exceeded maxResponseBytes")
            if wasReset: raise newException(IOError, "navi: http/3 stream reset")
            if lengthBad: raise newException(IOError, h3BodyLengthErr)
            if not sr.capped.streamComplete:   # compressed stream cut short mid-decode
              raise newException(IOError, truncatedBodyErr)
            sr.resp.trailers = initHeaders(trailers)
            return ""
          let decoded = sr.capped.feed(raw,
            if sr.capped.encodingResolved: "" else: sr.resp.headers.get("content-encoding"))
          if decoded.len == 0: continue   # decoder buffered input; pull more
          return decoded
      except CatchableError as e:
        if sr.phase == spOpen: sr.phase = spDrained
        stop(sr.up)
        disarm(sr.guard)
        sr.qc.freeStream(sr.h3sid)
        raiseUpload(sr.up, e)
    else: discard

proc readChunk*(sr: StreamResponse): Future[string] {.async.} =
  ## Pull the next decoded body chunk, or "" once the body is fully read. At end an
  ## h1 connection is returned to the pool (or closed) and an h2 stream is dropped
  ## on the shared connection, and the guard is disarmed; a cap breach or h2 reset
  ## closes/drops and reraises. The guard stays armed across the incremental reads,
  ## so a handle dropped before EOF is still cleaned up by it.
  ##
  ## Each read is bounded by what remains of the stream's total deadline (set from
  ## `totalMs` at open), so a wedged peer trips TimeoutError rather than hanging the
  ## body forever -- matching the sync backend, whose `Conn` deadline persists from
  ## connect across every body read. Unbounded (totalMs == 0) reads plainly.
  if sr.phase != spOpen: return ""
  if not sr.bounded and sr.cancel.isNil:
    return await readChunkRaw(sr)
  let budget = if sr.bounded: sr.remainingMs() else: 0
  if sr.bounded and budget <= 0 or sr.cancel.cancelled:
    await sr.close()              # as a read that timed out or was cancelled would
    throwIfCancelled(sr.cancel)
    raise newException(TimeoutError, "navi: request timed out")
  let read = readChunkRaw(sr)
  if read.finished: return await read       # no need to arm anything
  try: return await guard(budget, read, sr.cancel)
  except CatchableError as e:
    # On chronos the read was cancelled, and has taken the connection down. On
    # asyncdispatch it is still parked on it: closing is what ends it.
    if e of TimeoutError or e of RequestCancelledError: await sr.close()
    raise

proc drain*(sr: StreamResponse, sink: BodySink): Future[void] {.async.} =
  ## Deliver the response body to `sink` as it arrives (decoded and size-capped),
  ## awaiting it per chunk so a slow sink backpressures the peer. Then return an
  ## http/1.1 connection to the pool (or close it if it cannot be reused); an h2
  ## stream just finishes on the shared connection. Consumes the handle: call once.
  ## On error the connection is closed/reset and the error re-raised. Prefer `each`.
  if sr.phase != spOpen:
    raise newException(IOError, "navi: stream already drained or closed")
  if sr.cancel.cancelled:
    await sr.close()
    throwIfCancelled(sr.cancel)
  disarm(sr.guard)                      # from here `drain` owns the teardown
  # Bound the whole body drain by what remains of the total deadline (sync parity):
  # guard the draining future by the remaining budget, and by the stream's token.
  let budget = if sr.bounded: max(sr.remainingMs(), 1) else: 0    # 0 is no limit
  let guarded = sr.bounded or not sr.cancel.isNil
  let abort = newAbort(budget, sr.cancel)
  let sink =
    if abort.isNil: sink
    else: BodySink(proc(data: string): Future[void] {.async.} =
      throwIfCancelled(abort)            # given up: the sink gets nothing more
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          await sink(data))
  case sr.kind
  of skH2:
    let hook = onAbort(abort, (stop(sr.up); sr.mux.dropStream(sr.stream)))
    defer: abort.disarmHook(hook)
    try:
      # `guard` is generic over the guarded future's result and has no void arm, so
      # give the drain a bool result to bound it by the remaining budget.
      proc drainH2(): Future[bool] {.async.} =
        await sr.mux.drainDownload(sr.stream, sink); return true
      if guarded: discard await guard(budget, drainH2(), sr.cancel, abort)
      else: discard await drainH2()
      sr.phase = spDrained                 # drainDownload freed the stream
      stop(sr.up)
      sr.resp.trailers = initHeaders(sr.stream.trailers)
    except CatchableError as e:
      sr.phase = spDrained                 # ...on error too, so the guard won't double-free
      stop(sr.up)
      raiseUpload(sr.up, e)
  of skH1:
    let hook = onAbort(abort, (stop(sr.up); shutdownConn(sr.transport)))
    defer: abort.disarmHook(hook)
    try:
      var keep = false
      proc drainH1(): Future[bool] {.async.} =
        h1DrainBody(sr.h1Side, sr.parser, sink, keep, sr.decompress, sr.cap); return true
      if guarded: discard await guard(budget, drainH1(), sr.cancel, abort)
      else: discard await drainH1()
      sr.phase = spDrained
      abort.disarmHook(hook)          # before the connection can serve anyone else
      let whole = await sr.settle()
      if not sr.client.poolIdle(sr.key, sr.transport, whole and keep):
        await closeExchange(sr.transport, sr.up)
      sr.checkUpload()
      sr.resp.trailers = sr.parser.trailers
    except CatchableError as e:
      if sr.phase == spOpen: sr.phase = spDrained
      stop(sr.up)
      await closeExchange(sr.transport, sr.up)
      raiseUpload(sr.up, e)
  of skH3:
    when defined(naviHttp3):
      # `readChunkRaw` decodes, applies the cap and frees the stream at its end or on an
      # error of its own. A sink that raises, or is given up, leaves that to this proc, the
      # guard being disarmed.
      let hook = onAbort(abort, (stop(sr.up); sr.qc.freeStream(sr.h3sid)))
      defer: abort.disarmHook(hook)
      proc drainH3(): Future[bool] {.async.} =
        while true:
          let chunk = await sr.readChunkRaw()
          if chunk.len == 0: return true
          {.cast(gcsafe).}:
            {.cast(raises: [CatchableError]).}:
              await sink(chunk)
      try:
        if guarded: discard await guard(budget, drainH3(), sr.cancel, abort)
        else: discard await drainH3()
      except CatchableError:
        if sr.phase == spOpen: sr.phase = spDrained
        stop(sr.up)
        sr.qc.freeStream(sr.h3sid)
        raise
    else: discard

template each*(sr: StreamResponse; chunk, body: untyped): untyped =
  ## Drain the streaming body, running `body` for each decoded chunk with `chunk`
  ## bound to it (an owned `string`, moved from navi's read buffer). The outer
  ## `await` is baked in, so call it inside an async proc without one:
  ##   let res = await api.stream.get(url)
  ##   res.each(chunk): await outFile.write(chunk)
  ##
  ## `body` runs as a proc, so `break`/`continue`/`return` cannot escape the loop
  ## from inside it. To stop early, don't call `each` and `close` the handle, or
  ## raise from `body` (which closes/resets the connection and propagates).
  await sr.drain(proc(chunk: string): Future[void] {.async.} = body)

