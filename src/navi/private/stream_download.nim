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
    phase: StreamPhase         ## spOpen -> spDrained (body fully read, or failed) or
                               ## spClosed (disposed without draining); see StreamPhase
    reading: bool              ## a read is under way (its producer may call back)
    failed: ref CatchableError ## the error that ended the exchange; see `fail`
    guard: StreamGuard         ## closes the connection if the handle is dropped
                               ## before drain/close (see navi/private/streamguard)
    capped: CappedDecoder      ## decode + size-cap state carried across readChunk
                               ## calls (the decoder is chosen on the first chunk)
    up: UploadBody             ## the request body, sent while the response is read (see
                               ## stream_upload); nil on h3 when there is none
    duplex: Duplex             ## the h1/h2 connection, nil on h3
    sentAll: bool              ## the whole request body went out (see `bodySent`)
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
        encoding: string       ## the Content-Encoding, which `resp` may no longer have
        turn: H3Turn           ## one step before each wait: the upload and the bounds
      else: discard
  StreamResponse* = ref StreamResponseObj

proc noteSent(sr: StreamResponse) =
  ## Record whether the whole request body is out, while the transport can still tell.
  if sr.up == nil: sr.sentAll = true
  elif sr.duplex != nil: sr.sentAll = sr.duplex.sent
  elif sr.kind == skH3:
    when defined(naviHttp3): sr.sentAll = sr.qc.uploadSent(sr.h3sid)

proc endExchange(sr: StreamResponse) =
  ## Close the connection, and let go of the closures that made the request body.
  closeNow(sr.guard)
  if sr.up != nil: sr.up.release()

proc close*(sr: StreamResponse) =
  ## Dispose a streaming handle whose body will not be fully drained: closes the
  ## underlying connection (a partially-read response cannot be safely pooled).
  ## A request body not fully sent is cut short, which the server sees. Idempotent, and
  ## a no-op once the body has been drained.
  if sr == nil or sr.phase != spOpen: return    # nil: by a body producer that was asked
  sr.noteSent()                                 # before `stream` returned
  sr.phase = spClosed
  if sr.reading: sr.up.stopped = true    # by the body producer, under a read: that one
  else: sr.endExchange()                 # still needs the connection, and closes it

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
  if sr.phase == spOpen: sr.noteSent()
  sr.sentAll

proc openStream(client: Navi, req0: Request, trailersAtEnd: TrailerProducer,
                cancel: CancelToken, deadline: MonoTime,
                bounded: bool): StreamResponse =
  ## Send one request and read its headers, returning a handle that holds the
  ## checked-out connection with the body pending. A stale pooled connection is
  ## retried once on a fresh one. Does not throw on non-2xx.
  ##
  ## A produced body is sent once: a failed attempt moves on to another connection only
  ## if its producer was never asked for a chunk.
  var rq = req0
  var up: UploadBody
  proc freshUpload(): UploadBody =
    up = newUpload(req0, trailersAtEnd, cancel)
    up
  proc replayable(): bool = up == nil or isReplayable(req0) or not up.pulled
  let proxy = resolveProxy(rq.settings, rq.url)
  rq.applyProxy(proxy)
  rq.settings.enforceCleartext(rq.url)
  let key = connKey(rq.url, proxy)
  let decompress = rq.settings.wantsDecompress
  let cap = rq.settings.maxResponseBytes
  # What the hops before this one, and then a failed h3 attempt, have left of the budget.
  var totalMs = if bounded: max(1, remainingMs(deadline)) else: 0

  when defined(naviHttp3):
    # Stream over HTTP/3 when the origin has advertised h3 (Alt-Svc). Blocking twin
    # of the async openStreamConn skH3 path: open a QUIC connection, submit, read the
    # headers, and return a handle whose readChunk pulls the body. The connection is
    # per-stream (no sync h3 pooling, matching the buffered path) and closed at EOF /
    # by the guard. A QUIC failure falls through to the h2/h1 pool below under the
    # same discipline as the buffered leg (#378): a bare `QuicError` is provably
    # pre-submit and may fall back for any method, while a `QuicSubmittedError`
    # (raised by `awaitHeaders` once the stream is on the wire) only falls back when
    # the request is replayable and idempotent; otherwise a submitted-then-reset POST
    # would be silently re-sent.
    if rq.settings.wantsH3 and rq.url.isTls and client.altSvc != nil and
       client.config.tls.h3TlsUsable and not proxy.isSet:   # see `allowsH3`
      let ep = client.altSvc.h3Endpoint("https", rq.url.host, rq.url.port)
      if ep.isSome:
        client.reapIdle()
        try:
          # RFC 7838 2.4: stop dialling an alternative that will not connect (#432).
          # Shared with the other h3 openers (#453).
          let conn = client.altSvc.openH3Tracked(rq.url.host, rq.url.port, ep.get,
            h3Open(ep.get.host, ep.get.port, sni = rq.url.host,
                   tls = client.config.tls,
                   connectMs = h3ConnectMs(rq.settings.connectMs, totalMs),
                   authority = rq.url.authority))
          conn.endpoint = ep.get
          conn.limitReads(rq.settings.readMs,
                          if totalMs > 0: max(1, remainingMs(deadline)) else: 0)
          let fwd = h3HeaderList(rq)
          let hasBody = req0.bodyStream != nil or trailersAtEnd != nil or
                        req0.body.len > 0 or req0.trailers.len > 0
          up = if hasBody: freshUpload() else: nil
          let sid =
            if up == nil: conn.submitStream($rq.verb, rq.url.requestTarget, fwd)
            else: conn.submitUpload($rq.verb, rq.url.requestTarget, fwd)
          if sid < 0:
            conn.report(client.altSvc, rq.url.host, rq.url.port, failed = true)
            conn.close()
            raise newException(QuicError, "navi HTTP/3: the server allows no stream")
          try:
            let turn = conn.h3Turn(sid, up, cancel, deadline, bounded)
            let (status, hdrs) = conn.awaitHeaders(sid, turn)
            client.reportH3(conn, rq.url)
            let headers = initHeaders(hdrs)
            return StreamResponse(kind: skH3, qc: conn, h3sid: sid, turn: turn, up: up,
              encoding: headers.contentEncoding,
              resp: initResponse(status, "", "HTTP/3", headers, ""),
              client: client, key: key, decompress: decompress, cap: cap,
              capped: initCappedDecoder(decompress, cap))
          except CatchableError as e:
            client.reportH3(conn, rq.url, e)
            conn.freeStream(sid); conn.close(); raise
        except QuicError, UnprocessedError:
          let e = getCurrentException()
          # The inner handler above already freed the stream and closed the
          # connection; all that is left is whether this request may be replayed.
          if not replayable() or
             not (if e of UnprocessedError: replayableAfterError(rq, e)
                  else: mayFallBackFromH3(rq, e of QuicSubmittedError)):
            {.cast(raises: [CatchableError]).}: raise      # (see h3Transport)
          # otherwise fall back to the h2/h1 transport below
          if totalMs > 0: totalMs = max(1, remainingMs(deadline))

  proc openOn(pc: PooledConn[Conn]): StreamResponse =
    ## Run the open phase on `pc`, which is closed on any failure.
    try:
      if pc.h2 != nil:
        # The cap is THIS client's, not the one the pooled connection was opened with:
        # the pool is shared with an `sse()` stream's view, whose cap is off (#466).
        let duplex = h2OpenDuplex(pc.transport, pc.h2, rq, freshUpload(), cap)
        let sid = duplex.sid
        StreamResponse(kind: skH2, h2pc: pc, sid: sid, up: up, duplex: duplex,
                       resp: toResponse(pc.h2.respSnapshot(sid)), client: client,
                       key: key, decompress: decompress, cap: cap,
                       capped: initCappedDecoder(decompress, cap))
      else:
        var parser: H1Parser
        let duplex = h1OpenDuplex(pc.transport, rq, freshUpload(), true, parser)
        StreamResponse(kind: skH1, pc: pc, parser: parser, up: up, duplex: duplex,
                       resp: parser.toResponse(), client: client, key: key,
                       decompress: decompress, cap: cap,
                       capped: initCappedDecoder(decompress, cap))
    except CatchableError:
      try: pc.transport.close()
      except CatchableError: discard
      raise

  var (found, pc) = client.takeIdle(key, rq.settings.http)
  if found:
    # A pooled connection adopts the CURRENT config's read timeout and per-attempt
    # deadline, not the ones it was opened with (issue #360, which fixed only the
    # buffered path). It matters here because the pool is shared with an `sse()`
    # stream's config-carrying view (#466): without this, an SSE read on a connection
    # the caller opened would inherit the caller's read timeout where the stream wants
    # its own idle bound, and the caller's next streamed request on a connection the
    # SSE stream pooled would inherit the stream's (45 s by default, total off).
    rearm(pc.transport, rq.settings.readMs, totalMs)
    let deadline = initRetryDeadline(totalMs)
    try: return openOn(pc)
    except CatchableError as e:            # pooled connection was stale
      # Open a fresh connection only when replay is safe (the same predicate as the
      # buffered/async paths; matching Go net/http / RFC 9110 9.2.2): an idempotent
      # method, a proven-unprocessed error, or an Idempotency-Key-vouched keep-alive
      # race. A non-idempotent method without a key -- e.g. api.stream(POST, ...) whose
      # pooled connection dropped before any response -- is NOT replayed (it may already
      # have been processed); a non-rewindable streamed body is never re-sent. This sync
      # openStream has no outer retry loop, so this in-place fall-through is the only
      # replay (previously it replayed unconditionally, unlike the buffered path).
      if not (replayable() and replayableAfterError(req0, e)): raise
      totalMs = deadline.nextHopMs

  var replays = ord(found)
  let ends = initRetryDeadline(totalMs)
  while true:
    let transport = client.dial(rq, proxy, totalMs)
    var npc = PooledConn[Conn](transport: transport)
    if transport.protocol == "h2":
      npc.h2 = initH2Conn(client.sharedConnCap, client.config.h2StreamWindow,
                          client.config.h2ConnWindow)
      try: transport.sendAll(npc.h2.preamble())
      except CatchableError:
        try: transport.close()
        except CatchableError: discard
        raise
    try: return openOn(npc)
    except UnprocessedError as e:
      if replays >= maxReplays or not (replayable() and replayableOnFresh(req0, e)): raise
      inc replays
      totalMs = ends.nextHopMs

proc streamResolved(client: Navi, verb: HttpVerb, target: string, headers: Headers,
                    params: seq[(string, string)], cancel: CancelToken,
                    body: ResolvedBody, trailers: Headers,
                    trailersAtEnd0: TrailerProducer): StreamResponse =
  ## `stream` with its body argument resolved, as `requestResolved` is to `request`.
  ##
  ## A produced body can be sent once. A redirect that carries the body on (307/308), or
  ## a digest challenge, is followed only when the producer was never asked for a chunk
  ## (an `Expect: 100-continue` upload the server answered first); otherwise the 3xx/401
  ## is returned as is, like the buffered path does (#295).
  var trailersAtEnd = trailersAtEnd0
  var rreq = buildRequest(client.config, verb, target, headers, body, params = params,
                          trailers = trailers)
  if trailersAtEnd != nil: rreq.hasStreamedBody = true   # asked for only once
  let budgetMs = client.config.streamMs
  let bounded = budgetMs > 0
  let deadline = deadlineAfter(budgetMs)
  let digestOrigin = originKey(rreq.url)   # digest creds only for this origin
  var answered = false          # this hop's Authorization answers a digest challenge
  var hops = 0
  let limit = rreq.settings.redirectLimit
  while true:
    throwIfCancelled(cancel)
    validateRequest(rreq)             # reject CR/LF in the host, target or any field
    let ownCookie = rreq.headers.contains("cookie")    # not the jar's
    applyCookies(client.jar, rreq)
    let handle = openStream(client, rreq, trailersAtEnd, cancel, deadline, bounded)
    handle.cancel = cancel
    handle.resp.trailers = initHeaders()   # they may be in already; see `trailers`
    when defined(naviHttp3):
      # Learn h3 from a streamed response too, so a later stream (or SSE stream, which
      # shares this cache) can be opened on h3 straight away.
      client.recordAltSvc(rreq, handle.resp)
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
    let mayResend = handle.up == nil or isReplayable(rreq) or not handle.up.pulled
    if mayResend and originKey(rreq.url) == digestOrigin:
      let auth = digestAnswer(rreq.settings.auth, rreq, handle.resp)
      if auth.len > 0:
        handle.close()
        rreq.headers["authorization"] = auth
        answered = true
        if not ownCookie: rreq.headers.del("cookie")   # the 401 may have set one
        continue
    let location = handle.headers.get("location")
    let keepsBody = preservesBody(handle.status, rreq.verb)
    if shouldFollowRedirect(handle.status, hops, limit, location) and
       (mayResend or not keepsBody):
      handle.close()
      if not keepsBody: trailersAtEnd = nil
      rreq = redirectRequest(rreq, handle.status, location, answered)
      answered = false
      inc hops
    else:
      if handle.decompress: handle.resp.headers.markStreamed(handle.status, rreq.verb)
      return handle

proc stream*[B](client: Navi, verb: HttpVerb, target: string,
                headers = initHeaders(), params: seq[(string, string)] = @[],
                cancel: CancelToken = nil, body: B = "",
                trailers = initHeaders(),
                trailersAtEnd: TrailerProducer = nil): StreamResponse =
  ## Open a streaming response: perform the request, follow redirects and digest
  ## auth to the final response, and return a handle whose status/headers are
  ## available immediately while the body streams on demand via `each`/`drain`.
  ##
  ## Unlike `request`, this does NOT throw on a non-2xx status (inspect `status`),
  ## and middleware is not applied. Redirect/digest hops are opened as streams and
  ## their bodies discarded (their connections closed). Consume the returned handle
  ## with `each`/`drain`, or `close` it if you decide not to read the body.
  ##
  ## `body` is dispatched by type as in `request`. A `BodyProducer` or `BodyIterator`
  ## streams the upload **in full duplex**: the handle is returned as soon as the
  ## response headers arrive, which may be before the upload has ended, and the rest of
  ## the body goes out while the response is read. This client has no background task, so
  ## the upload moves only inside `readChunk`/`drain`/`each`, and while the producer
  ## itself blocks no response is read either. Both ways have backpressure.
  ##
  ## * A response that ends first ends the exchange: the rest of the upload is dropped
  ##   and `bodySent` stays false.
  ## * A failing producer fails the exchange: its error is raised from here or from the
  ##   read it ran in, and the server sees an aborted request, never a complete one.
  ## * `close`, dropping the handle, `cancel` and the timeouts stop the upload too.
  ## * A producer cannot rewind, so a request it has started is never sent twice: a
  ##   307/308 or a digest challenge is returned as is.
  ##
  ## `trailers` are sent after the body. `trailersAtEnd` is asked for more of them once
  ## the body has ended, for a caller that does not know them earlier.
  ##
  ## `timeouts.total` and `timeouts.attempt` (the smaller of the two: a stream is one
  ## attempt) bound the exchange from the connect to the end of the body, all redirect
  ## hops included.
  ##
  ## The verb-named sugar `api.stream.get(target)` (and the six other verbs) forwards
  ## here; this verb-as-argument form is the full-control layer, as `request` is to
  ## the buffered verb helpers.
  streamResolved(client, verb, target, headers, params, cancel, toBody(body), trailers,
                 trailersAtEnd)

proc unreadable(sr: StreamResponse): ref CatchableError =
  ## Why there is nothing more to read.
  if sr.failed != nil: sr.failed.again
  else: newException(IOError, "navi: stream already drained or closed")

proc fail(sr: StreamResponse, e: ref CatchableError) =
  ## End the exchange with an error, which every later read raises as well: the body is
  ## incomplete, and "" would say the opposite.
  if sr.phase == spOpen:
    sr.noteSent()
    sr.phase = spDrained
  if sr.phase != spClosed: sr.failed = e
  sr.endExchange()

proc readChunk*(sr: StreamResponse): string =
  ## Pull the next decoded body chunk, or "" once the body is fully read. At end the
  ## connection is returned to the pool (or closed) and the guard disarmed, exactly
  ## as `drain` does. Call it until it returns "". This is the break-friendly pull form
  ## (a `while (let c = sr.readChunk(); c.len > 0)` loop) that the SSE reader builds
  ## on; `drain`/`each` remain the push form.
  ##
  ## An error ends the exchange and closes the connection: a cap breach, a reset, a
  ## timeout, a cancellation. So "" is only ever the real end of the body: a read after an
  ## error raises that error again. A handle that the caller has closed gives "".
  if sr.phase != spOpen:
    if sr.failed != nil: raise sr.failed.again
    return ""
  if sr.reading: raise newException(IOError, oneReadErr)
  sr.reading = true
  GC_ref(sr)             # the body producer may drop the last reference of the caller
  defer:
    sr.reading = false
    GC_unref(sr)
  try:
    throwIfCancelled(sr.cancel)
    case sr.kind
    of skH2:
      result =
        h2ReadChunk(sr.duplex, sr.h2pc.h2, sr.sid, sr.capped, sr.resp.trailers)
      if result.len == 0:                       # end of stream
        let idle = sr.duplex.finish()
        sr.noteSent()
        sr.phase = spDrained
        if idle and sr.h2pc.h2.canReuse and pushIdle(sr.client.pool, sr.key, sr.h2pc):
          disarm(sr.guard)
        else: closeNow(sr.guard)
    of skH1:
      result =
        h1ReadChunk(sr.duplex, sr.parser, sr.capped)
      if result.len == 0:                       # end of body
        sr.resp.trailers = sr.parser.trailers
        discard sr.duplex.finish()
        sr.noteSent()
        sr.phase = spDrained
        if sr.sentAll and sr.parser.keepAliveAfter() and
           pushIdle(sr.client.pool, sr.key, sr.pc): disarm(sr.guard)
        else: closeNow(sr.guard)
    of skH3:
      when defined(naviHttp3):
        # h3 body arrives raw; apply the same streamed decode + size-cap as h1, then
        # close the per-stream connection at EOF (a reset surfaces as an error). The
        # guard does freeStream + close, so closeNow both frees and tears down.
        while true:
          if sr.capped.pending:
            if sr.capped.expanding: discard sr.turn()    # raises if it is given up
            let decoded = sr.capped.step()
            if decoded.len > 0: return decoded
            continue
          let raw = sr.qc.readStreamBody(sr.h3sid, sr.turn)
          if raw.len == 0:                       # EOF
            sr.noteSent()
            sr.phase = spDrained
            let wasReset = sr.qc.streamWasReset(sr.h3sid)
            let tooLarge = sr.qc.streamTooLarge(sr.h3sid)         # before the guard frees it
            let lengthBad = sr.qc.streamLengthMismatch(sr.h3sid)  # before the guard frees it
            let trailers = sr.qc.streamTrailers(sr.h3sid)         # before the guard frees it
            closeNow(sr.guard)
            if tooLarge:
              raise newException(ResponseTooLargeError,
                "navi: response exceeded maxResponseBytes")
            if wasReset: raise newException(IOError, "navi: http/3 stream reset")
            if lengthBad: raise newException(IOError, h3BodyLengthErr)
            if not sr.capped.streamComplete:       # compressed stream cut short mid-decode
              raise newException(IOError, truncatedBodyErr)
            sr.resp.trailers = initHeaders(trailers)
            return ""
          sr.capped.feed(raw, sr.encoding)
      else: discard
  except CatchableError as e:
    sr.fail(e)
    if sr.phase == spClosed: return ""         # by the body producer
    raise

proc drain*(sr: StreamResponse, sink: BodySink) =
  ## Deliver the response body to `sink` as it arrives (decoded and size-capped),
  ## then return the connection to the pool (or close it if it cannot be reused).
  ## Consumes the handle: call once. On error the connection is closed and the
  ## error re-raised. Prefer the `each` template for the common case.
  ##
  ## `readChunk` owns the per-transport decode, size-cap, EOF teardown (pool-return
  ## or close), and error handling for h1/h2/h3 alike, so drain is one loop over it
  ## for every transport (as the h3 arm always was) rather than a per-protocol ladder.
  if sr.phase != spOpen: raise sr.unreadable
  GC_ref(sr)                       # as in `readChunk`, for the sink too
  defer: GC_unref(sr)
  while true:
    let c = sr.readChunk()
    if c.len == 0:
      if sr.phase == spClosed: raise sr.unreadable      # by the sink
      break
    try: sink(c)
    except CatchableError as e:
      sr.fail(e)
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
