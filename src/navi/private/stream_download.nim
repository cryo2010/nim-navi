## Streaming downloads: the pull-based StreamResponse handle.
## `include`d by navi.nim (the sync entry); shares its imports, the `Navi`
## type, and the pooled-transport engine. Not a standalone module.

# --- Streaming downloads (pull-based handle) ---

type
  StreamKind = enum skH1, skH2, skH3
  StreamResponseObj = object
    ## The response of a streaming request: status/headers are available
    ## immediately while the body is drained on demand. Holds the checked-out
    ## connection (removed from the pool) until `drain` returns it or `close`
    ## disposes it. The protocol is a discriminated union (mirroring the async
    ## `impl_stream.nim` StreamResponse), so dispatch is `case sr.kind` rather
    ## than the old nil-pointer-as-tag (`pc.h2 != nil` / `qc != nil`).
    resp: Response             ## header snapshot (status/headers; empty body)
    client: Navi
    key: string                ## origin key, for returning the connection to the pool
    decompress: bool
    cap: int
    cancel: CancelToken
    phase: StreamPhase         ## spOpen -> spDrained (body fully read) or spClosed
                               ## (disposed without draining); see StreamPhase
    guard: StreamGuard         ## closes the connection if the handle is dropped
                               ## before drain/close (see navi/private/streamguard)
    capped: CappedDecoder      ## decode + size-cap state carried across readChunk
                               ## calls (the decoder is chosen on the first chunk)
    case kind: StreamKind
    of skH1:
      pc: PooledConn[Conn]     ## the checked-out connection (returned to the pool at EOF)
      parser: H1Parser
    of skH2:
      h2pc: PooledConn[Conn]   ## the checked-out h2 connection (h2pc.h2 != nil)
      sid: uint32              ## our http/2 stream id on it
    of skH3:
      when defined(naviHttp3):
        qc: QuicConn           ## the per-stream h3 connection (no sync h3 pooling)
        h3sid: int64           ## its h3 stream id
      else: discard
  StreamResponse* = ref StreamResponseObj

proc close*(sr: StreamResponse) =
  ## Dispose a streaming handle whose body will not be fully drained: closes the
  ## underlying connection (a partially-read response cannot be safely pooled).
  ## Idempotent, and a no-op once the body has been drained.
  if sr.phase != spOpen: return
  sr.phase = spClosed
  closeNow(sr.guard)

proc status*(sr: StreamResponse): int = sr.resp.status
  ## The response status code, available before the body is drained.
proc reason*(sr: StreamResponse): string = sr.resp.reason
proc httpVersion*(sr: StreamResponse): string = sr.resp.httpVersion
proc headers*(sr: StreamResponse): Headers = sr.resp.headers
proc ok*(sr: StreamResponse): bool = sr.resp.ok
  ## Whether the status is 2xx (checked by the caller; the pull API never throws).

proc openStream(client: Navi, req0: Request): StreamResponse =
  ## Send one request and read its headers, returning a handle that holds the
  ## checked-out connection with the body pending. A stale pooled connection is
  ## retried once on a fresh one. Does not throw on non-2xx.
  var rq = req0
  let proxy = resolveProxy(client.config, rq.url)
  rq.applyProxy(proxy)
  let alpn = if client.config.wantsH2 and rq.url.isTls: @["h2", "http/1.1"] else: @[]
  let key = connKey(rq.url, proxy)
  let decompress = client.config.wantsDecompress
  let cap = client.config.maxResponseBytes
  var totalMs = client.config.totalMs    # less what a failed h3 attempt has used

  when defined(naviHttp3):
    # Stream over HTTP/3 when the origin has advertised h3 (Alt-Svc). Blocking twin
    # of the async openStreamConn skH3 path: open a QUIC connection, submit, read the
    # headers, and return a handle whose readChunk pulls the body. The connection is
    # per-stream (no sync h3 pooling, matching the buffered path) and closed at EOF /
    # by the guard. A QUIC failure falls through to the h2/h1 pool below under the
    # same discipline as the buffered leg (#378): a bare `QuicError` is provably
    # pre-submit and may fall back for any method, while a `QuicSubmittedError`
    # (raised by `awaitHeaders` once the stream is on the wire) only falls back when
    # the request is replayable and idempotent. `stream` takes no request body here,
    # but the verb still may be non-idempotent (a streamed POST response), so the
    # gate matters: otherwise a submitted-then-reset POST is silently re-sent.
    if client.config.wantsH3 and rq.url.isTls and client.altSvc != nil and
       client.config.tls.h3TlsUsable and not proxy.isSet:   # see `allowsH3`
      let ep = client.altSvc.h3Endpoint("https", rq.url.host, rq.url.port)
      if ep.isSome:
        let deadline = deadlineAfter(totalMs)
        try:
          # RFC 7838 2.4: stop dialling an alternative that will not connect (#432);
          # the mark-broken/mark-working pair is shared with the other h3 openers (#453).
          let conn = client.altSvc.openH3Tracked(rq.url.host, rq.url.port,
            h3Open(ep.get.host, ep.get.port, sni = rq.url.host,
                   tls = client.config.tls,
                   maxBody = uint64(max(0, client.sharedConnCap)),
                   connectMs = h3ConnectMs(client.config.connectMs, totalMs),
                   authority = rq.url.authority))
          conn.limitReads(client.config.readMs,
                          if totalMs > 0: max(1, remainingMs(deadline)) else: 0)
          var fwd: seq[(string, string)]
          for k, v in rq.headers:
            let lk = k.toLowerAscii
            if lk notin h3SkipHeaders: fwd.add((lk, v))
          let sid = conn.submitStream($rq.verb, rq.url.requestTarget, fwd)
          if sid < 0:
            conn.close()
          else:
            try:
              let (status, hdrs) = conn.awaitHeaders(sid)
              return StreamResponse(kind: skH3, qc: conn, h3sid: sid,
                resp: initResponse(status, "", "HTTP/3", initHeaders(hdrs), ""),
                client: client, key: key, decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
            except CatchableError:
              conn.freeStream(sid); conn.close(); raise
        except QuicError as e:
          # The inner handler above already freed the stream and closed the
          # connection; all that is left is whether this request may be replayed.
          if not mayFallBackFromH3(rq, e of QuicSubmittedError): raise
          # otherwise fall back to the h2/h1 transport below
          if totalMs > 0: totalMs = max(1, remainingMs(deadline))

  for dead in reapExpired(client.pool):    # close idle connections past idleConnTimeout
    try: dead.transport.close() except CatchableError: discard
  var (found, pc) = popIdle(client.pool, key)
  if found:
    # A pooled connection adopts the CURRENT config's read timeout and per-attempt
    # deadline, not the ones it was opened with (issue #360, which fixed only the
    # buffered path). It matters here because the pool is shared with an `sse()`
    # stream's config-carrying view (#466): without this, an SSE read on a connection
    # the caller opened would inherit the caller's read timeout where the stream wants
    # its own idle bound, and the caller's next streamed request on a connection the
    # SSE stream pooled would inherit the stream's (45 s by default, total off).
    rearm(pc.transport, client.config.readMs, totalMs)
    let deadline = initRetryDeadline(totalMs)
    try:
      if pc.h2 != nil:
        # The cap is THIS client's, not the one the pooled connection was opened with:
        # the pool is shared with an `sse()` stream's view, whose cap is off (#466).
        let sid = h2SendAndReadHeaders(pc.transport, pc.h2, rq, cap)
        return StreamResponse(kind: skH2, h2pc: pc, sid: sid,
                              resp: toResponse(pc.h2.respSnapshot(sid)), client: client,
                              key: key, decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
      else:
        let parser = h1SendAndReadHeaders(pc.transport, rq, true)
        return StreamResponse(kind: skH1, pc: pc, parser: parser,
                              resp: parser.toResponse(), client: client, key: key,
                              decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
    except CatchableError as e:
      try: pc.transport.close()          # pooled connection was stale
      except CatchableError: discard
      # Open a fresh connection only when replay is safe (the same predicate as the
      # buffered/async paths; matching Go net/http / RFC 9110 9.2.2): an idempotent
      # method, a proven-unprocessed error, or an Idempotency-Key-vouched keep-alive
      # race. A non-idempotent method without a key -- e.g. api.stream(POST, ...) whose
      # pooled connection dropped before any response -- is NOT replayed (it may already
      # have been processed); a non-rewindable streamed body is never re-sent. This sync
      # openStream has no outer retry loop, so this in-place fall-through is the only
      # replay (previously it replayed unconditionally, unlike the buffered path).
      if not (isReplayable(req0) and replayableAfterError(req0, e)): raise
      totalMs = deadline.freshConnMs(e)

  let transport = connect(rq.url.host, rq.url.port, rq.url.isTls, client.config.tls,
                          proxy, alpn, client.config.connectMs, client.config.readMs,
                          totalMs)
  var npc = PooledConn[Conn](transport: transport)
  if transport.protocol == "h2":
    npc.h2 = initH2Conn(client.sharedConnCap)
    transport.sendAll(npc.h2.preamble())
    let sid = h2SendAndReadHeaders(transport, npc.h2, rq, cap)
    result = StreamResponse(kind: skH2, h2pc: npc, sid: sid,
                            resp: toResponse(npc.h2.respSnapshot(sid)), client: client,
                            key: key, decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
  else:
    let parser = h1SendAndReadHeaders(transport, rq, true)
    result = StreamResponse(kind: skH1, pc: npc, parser: parser,
                            resp: parser.toResponse(), client: client, key: key,
                            decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))

proc stream*(client: Navi, verb: HttpVerb, target: string,
             headers = initHeaders(), params: seq[(string, string)] = @[],
             cancel: CancelToken = nil): StreamResponse =
  ## Open a streaming response: perform the request, follow redirects and digest
  ## auth to the final response, and return a handle whose status/headers are
  ## available immediately while the body streams on demand via `each`/`drain`.
  ##
  ## Unlike `request`, this does NOT throw on a non-2xx status (inspect `status`),
  ## and middleware is not applied. Redirect/digest hops are opened as streams and
  ## their bodies discarded (their connections closed). Consume the returned handle
  ## with `each`/`drain`, or `close` it if you decide not to read the body.
  ##
  ## The verb-named sugar `api.stream.get(target)` (and the six other verbs) forwards
  ## here; this verb-as-argument form is the full-control layer, as `request` is to
  ## the buffered verb helpers.
  var rreq = buildRequest(client.config, verb, target, headers, params = params)
  let digestOrigin = originKey(rreq.url)   # digest creds only for this origin
  var hops = 0
  let limit = client.config.redirectLimit
  while true:
    throwIfCancelled(cancel)
    applyCookies(client.jar, rreq)
    let handle = openStream(client, rreq)
    handle.cancel = cancel
    when defined(naviHttp3):
      # Learn h3 from a streamed response too, so a later stream (or SSE stream, which
      # shares this cache) can be opened on h3 straight away.
      if client.altSvc != nil:
        let alt = handle.resp.headers.get("alt-svc")
        if alt.len > 0:
          # Gated on `rreq.url.isTls` inside `recordFrom`: an Alt-Svc header from a
          # cleartext stream must not name the https origin's h3 endpoint (#434).
          client.altSvc.recordFrom(rreq.url, alt)
    # Arm the leak-guard: if the handle is dropped without drain/close, close its
    # connection. Captures only the connection essentials (not `handle`, which cycles).
    case handle.kind
    of skH1:
      let pc = handle.pc
      handle.guard = newStreamGuard(proc() {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          try: pc.transport.close()
          except Exception: discard)   # best-effort finalizer: never propagate
    of skH2:
      let pc = handle.h2pc
      handle.guard = newStreamGuard(proc() {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          try: pc.transport.close()
          except Exception: discard)
    of skH3:
      when defined(naviHttp3):
        let qc = handle.qc
        let sid = handle.h3sid
        handle.guard = newStreamGuard(proc() {.gcsafe, raises: [].} =
          {.cast(gcsafe).}:
            try: qc.freeStream(sid); qc.close()
            except Exception: discard)
      else: discard
    storeCookies(client.jar, rreq.url, handle.resp)
    # 401 Digest challenge: re-open with an Authorization header (mirrors the
    # buffered path's maybeDigest), discarding the challenge body. The origin
    # check keeps digest credentials from being answered to a cross-origin
    # redirect target: redirectRequest strips Authorization on a cross-origin
    # hop, so without this the "no authorization header" test would pass and
    # digest would bypass that protection.
    if handle.status == 401 and client.config.auth.kind == akDigest and
       originKey(rreq.url) == digestOrigin and
       not rreq.headers.contains("authorization"):
      let chal = bestChallenge(handle.headers.getAll("www-authenticate"))
      if chal.isSome:
        let auth = digestAuthHeader(client.config.auth.user, client.config.auth.pass,
                                    $rreq.verb, rreq.url.requestTarget, chal.get)
        if auth.len > 0:
          handle.close()
          rreq.headers["authorization"] = auth
          continue
    let location = handle.headers.get("location")
    if shouldFollowRedirect(handle.status, hops, limit, location):
      handle.close()
      rreq = redirectRequest(rreq, handle.status, location)
      inc hops
    else:
      return handle

proc readChunk*(sr: StreamResponse): string =
  ## Pull the next decoded body chunk, or "" once the body is fully read. At end the
  ## connection is returned to the pool (or closed) and the guard disarmed, exactly
  ## as `drain` does; a size-cap breach or an h2 reset closes the connection and
  ## reraises. Call it until it returns "". This is the break-friendly pull form
  ## (a `while (let c = sr.readChunk(); c.len > 0)` loop) that the SSE reader builds
  ## on; `drain`/`each` remain the push form.
  if sr.phase != spOpen: return ""
  case sr.kind
  of skH2:
    try:
      result = h2ReadChunk(sr.h2pc.transport, sr.h2pc.h2, sr.sid, sr.capped)
      if result.len == 0:                       # end of stream
        sr.phase = spDrained
        if sr.h2pc.h2.canReuse and pushIdle(sr.client.pool, sr.key, sr.h2pc): disarm(sr.guard)
        else: closeNow(sr.guard)
    except CatchableError:
      if sr.phase == spOpen: sr.phase = spDrained  # consumed; the guard must not re-close
      closeNow(sr.guard)
      raise
  of skH1:
    try:
      result = h1ReadChunk(sr.pc.transport, sr.parser, sr.capped)
      if result.len == 0:                       # end of body
        sr.phase = spDrained
        if sr.parser.keepAliveAfter() and pushIdle(sr.client.pool, sr.key, sr.pc):
          disarm(sr.guard)
        else: closeNow(sr.guard)
    except CatchableError:
      if sr.phase == spOpen: sr.phase = spDrained  # consumed; the guard must not re-close
      closeNow(sr.guard)
      raise
  of skH3:
    when defined(naviHttp3):
      # h3 body arrives raw; apply the same streamed decode + size-cap as h1, then
      # close the per-stream connection at EOF (a reset surfaces as an error). The
      # guard does freeStream + close, so closeNow both frees and tears down.
      try:
        while true:
          let raw = sr.qc.readStreamBody(sr.h3sid)
          if raw.len == 0:                       # EOF
            sr.phase = spDrained
            let wasReset = sr.qc.streamWasReset(sr.h3sid)
            let tooLarge = sr.qc.streamTooLarge(sr.h3sid)         # before the guard frees it
            let lengthBad = sr.qc.streamLengthMismatch(sr.h3sid)  # before the guard frees it
            closeNow(sr.guard)
            if tooLarge:
              raise newException(ResponseTooLargeError,
                "navi: response exceeded maxResponseBytes")
            if wasReset: raise newException(IOError, "navi: http/3 stream reset")
            if lengthBad: raise newException(IOError, h3BodyLengthErr)
            if not sr.capped.streamComplete:       # compressed stream cut short mid-decode
              raise newException(IOError, truncatedBodyErr)
            return ""
          let decoded = sr.capped.feed(raw,
            if sr.capped.encodingResolved: "" else: sr.resp.headers.get("content-encoding"))
          if decoded.len == 0: continue          # decoder buffered input; pull more
          return decoded
      except CatchableError:
        if sr.phase == spOpen: sr.phase = spDrained
        closeNow(sr.guard)
        raise
    else: discard

proc drain*(sr: StreamResponse, sink: BodySink) =
  ## Deliver the response body to `sink` as it arrives (decoded and size-capped),
  ## then return the connection to the pool (or close it if it cannot be reused).
  ## Consumes the handle: call once. On error the connection is closed and the
  ## error re-raised. Prefer the `each` template for the common case.
  ##
  ## `readChunk` owns the per-transport decode, size-cap, EOF teardown (pool-return
  ## or close), and error handling for h1/h2/h3 alike, so drain is one loop over it
  ## for every transport (as the h3 arm always was) rather than a per-protocol ladder.
  if sr.phase != spOpen:
    raise newException(IOError, "navi: stream already drained or closed")
  if sr.cancel.cancelled:
    sr.close()
    throwIfCancelled(sr.cancel)
  try:
    while true:
      let c = sr.readChunk()
      if c.len == 0: break
      sink(c)
  except CatchableError:
    # readChunk already tears down (phase -> spDrained + closeNow) on its own
    # errors; a sink error escapes it with the connection still open (phase still
    # spOpen), so close it here. Guarding on spOpen avoids a double closeNow.
    if sr.phase == spOpen:
      sr.phase = spDrained
      closeNow(sr.guard)
    raise

template each*(sr: StreamResponse; chunk, body: untyped): untyped =
  ## Drain the streaming body, running `body` for each decoded chunk with `chunk`
  ## bound to it (an owned `string`, moved from navi's read buffer, no copy):
  ##   let res = api.stream.get(url)
  ##   res.each(chunk): outFile.write(chunk)
  ## Sugar over `drain`; the connection is returned/closed when the body is done.
  ##
  ## `body` runs as a proc, so `break`/`continue`/`return` cannot escape the loop
  ## from inside it. To stop early, either don't call `each` and `close` the handle,
  ## or raise from `body` (which closes the connection and propagates out of `each`).
  sr.drain(proc(chunk: string) {.raises: [CatchableError].} = body)
