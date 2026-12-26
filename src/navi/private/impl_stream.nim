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
    case kind: StreamKind
    of skH1:
      transport: Conn          ## the checked-out http/1.1 connection
      parser: H1Parser
    of skH2:
      mux: H2Mux               ## the shared connection (stays live for reuse)
      sid: uint32              ## our stream on it
    of skH3:
      when defined(naviHttp3):
        qc: QuicConn      ## the shared h3 connection (stays live for reuse)
        h3sid: int64           ## our QUIC stream on it
      else: discard
  StreamResponse* = ref StreamResponseObj

proc close*(sr: StreamResponse): Future[void] {.async.} =
  ## Dispose a streaming handle whose body will not be fully drained: closes the
  ## http/1.1 connection (a partially-read response cannot be pooled) or resets the
  ## h2 stream (the shared connection stays up). Idempotent; a no-op once drained.
  if sr.phase != spOpen: return
  sr.phase = spClosed
  disarm(sr.guard)                    # we do the awaitable teardown ourselves
  case sr.kind
  of skH1: await close(sr.transport)
  of skH2: await sr.mux.abandon(sr.sid)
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

proc openStreamConn(client: Navi, req: Request): Future[StreamResponse] {.async.} =
  ## Send one request and read its headers, returning a handle with the body
  ## pending: multiplexed over a shared h2 connection when available/negotiable,
  ## otherwise a pooled http/1.1 connection. Mirrors `transport`, but stops at the
  ## response headers. Does not throw on non-2xx. `applyProxy` must have run on `req`.
  let origin = connKey(client.config, req.url)   # the bare origin whenever h3 is allowed
  let wantH2 = client.config.wantsH2 and req.url.isTls
  let decompress = client.config.wantsDecompress
  let cap = client.config.maxResponseBytes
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
    if client.config.wantsH3 and req.url.isTls and req.bodyStream == nil and
       client.config.tls.h3TlsUsable and client.config.allowsH3(req.url):
      let ep = client.altSvc.h3Endpoint("https", req.url.host, req.url.port)
      if ep.isSome:
        try:
          let qc = await client.getH3Conn(origin, ep.get, req)
          var fwd: seq[(string, string)]
          for k, v in req.headers:
            let lk = k.toLowerAscii
            if lk notin h3SkipHeaders: fwd.add((lk, v))
          let sid = qc.submitStream($req.verb, req.url.requestTarget, fwd, req.body)
          if sid >= 0:
            let hook = onAbort(req.abort, qc.freeStream(sid))
            defer: req.abort.disarmHook(hook)
            try:
              let (status, hdrs) = await qc.awaitHeaders(sid)
              return StreamResponse(kind: skH3, qc: qc, h3sid: sid,
                resp: initResponse(status, "", "HTTP/3", initHeaders(hdrs), ""),
                client: client, key: origin, decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
            except CatchableError:                 # header wait failed or was cancelled
              qc.freeStream(sid)                   # (e.g. timeout): free the submitted
              raise                                # stream so it isn't left on the wire
        except QuicError as e:
          throwIfCancelled(req.abort)
          if client.h3conns.getOrDefault(origin, nil) != nil and
             not client.h3conns[origin].alive:
            client.h3conns.del(origin)     # drop a dead connection either way
          # Only then decide whether this request may be replayed on h2/h1: the
          # eviction above is connection hygiene and has to happen even when the
          # error propagates.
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
      try:
        let sid = await mux.sendAndReadHeaders(h2HeaderList(req), req.body,
          req.bodyStream, h2TrailerList(req), false, nil, cap, req.abort)
        return StreamResponse(kind: skH2, mux: mux, sid: sid,
          resp: toResponse(mux.respSnapshot(sid)), client: client, key: origin,
          decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
      except CatchableError as e:
        if not (isReplayClassError(e) and isReplayable(req) and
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
    let hook = onAbort(req.abort, shutdownConn(pc.transport))
    defer: req.abort.disarmHook(hook)
    try:
      let parser = h1SendAndReadHeaders(pc.transport, req, true)
      return StreamResponse(kind: skH1, transport: pc.transport, parser: parser,
        resp: parser.toResponse(), client: client, key: origin,
        decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
    except CatchableError as e:
      await close(pc.transport)     # pooled connection was stale
      raiseCancellation(e)
      throwIfCancelled(req.abort)
      # Open a fresh connection only when replay is safe (the same predicate as the
      # buffered path; matching Go net/http / RFC 9110 9.2.2): an idempotent method, a
      # proven-unprocessed error, or an Idempotency-Key-vouched keep-alive race. A
      # non-idempotent method without a key -- e.g. api.stream(POST, ...) whose pooled
      # connection dropped before any response -- is NOT replayed (it may already have
      # been processed); a non-rewindable streamed body is never re-sent. streamOpen has
      # no outer retry loop, so this in-place fall-through is the only replay.
      if not (isReplayable(req) and replayableAfterError(req, e)): raise

  let (conn, mux) = await client.openFreshConn(req, origin, wantH2)
  if mux != nil:
    let sid = await mux.sendAndReadHeaders(h2HeaderList(req), req.body,
      req.bodyStream, h2TrailerList(req), false, nil, cap, req.abort)
    return StreamResponse(kind: skH2, mux: mux, sid: sid,
      resp: toResponse(mux.respSnapshot(sid)), client: client, key: origin,
      decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
  else:
    let hook = onAbort(req.abort, shutdownConn(conn))
    defer: req.abort.disarmHook(hook)
    try:
      let parser = h1SendAndReadHeaders(conn, req, true)
      return StreamResponse(kind: skH1, transport: conn, parser: parser,
        resp: parser.toResponse(), client: client, key: origin,
        decompress: decompress, cap: cap, capped: initCappedDecoder(decompress, cap))
    except CatchableError:
      await close(conn)                    # nothing else knows of it
      raise

proc streamOpen(client: Navi, verb: HttpVerb, target: string,
                headers: Headers, params: seq[(string, string)],
                cancel, abort: CancelToken): Future[StreamResponse] {.async.} =
  ## The OPEN phase of `stream`: perform the request, follow redirects and digest
  ## auth to the final response, and return the handle with its body pending. This
  ## is what `stream` wraps in `guard(totalMs, ...)` so connect + response headers +
  ## every redirect/digest hop stay within the total deadline (the buffered path
  ## bounds the same span via `guard` in `request`; the async backends' `connect`
  ## `discard totalMs` precisely because callers wrap with this outer guard).
  var rreq = buildRequest(client.config, verb, target, headers, params = params)
  rreq.abort = abort
  let digestOrigin = originKey(rreq.url)   # digest creds only for this origin
  var hops = 0
  let limit = client.config.redirectLimit
  while true:
    throwIfCancelled(cancel)
    applyCookies(client.jar, rreq)
    rreq.applyProxy(resolveProxy(client.config, rreq.url))
    let handle = await openStreamConn(client, rreq)
    handle.cancel = cancel
    if abort.cancelled:                    # nobody is left to take the handle
      await handle.close()
      throwIfCancelled(abort)
    when defined(naviHttp3):                       # learn h3 from a streamed response
      client.recordAltSvc(rreq, handle.resp)        # too; the cache is the caller's, so
                                                    # an SSE stream's own response teaches
                                                    # the client (#466)
    # Arm the leak-guard for the synchronous fallback teardown if the handle is
    # dropped without drain/close. Captures only the connection essentials (never
    # `handle`, which would cycle): the h1 transport, or the mux + stream id.
    case handle.kind
    of skH1:
      let t = handle.transport
      handle.guard = newStreamGuard(proc() {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          try: t.closeSync()
          except Exception: discard)     # best-effort finalizer: never propagate
    of skH2:
      let mux = handle.mux
      let sid = handle.sid
      handle.guard = newStreamGuard(proc() {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          try: (if mux != nil: mux.dropStream(sid))
          except Exception: discard)
    of skH3:
      when defined(naviHttp3):
        let qc = handle.qc
        let sid = handle.h3sid
        handle.guard = newStreamGuard(proc() {.gcsafe, raises: [].} =
          {.cast(gcsafe).}:
            try: (if qc != nil: qc.freeStream(sid))
            except Exception: discard)
      else: discard
    storeCookies(client.jar, rreq.url, handle.resp)
    # Origin check keeps digest credentials from being answered to a cross-origin
    # redirect target (redirectRequest strips Authorization on a cross-origin hop,
    # so without it the "no authorization header" test would pass and digest would
    # bypass that protection); mirrors the buffered path's maybeDigest.
    if handle.status == 401 and client.config.auth.kind == akDigest and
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
    if shouldFollowRedirect(handle.status, hops, limit, location):
      await handle.close()
      rreq = redirectRequest(rreq, handle.status, location)
      inc hops
    else:
      return handle

proc openWithin(client: Navi, openMs: int, verb: HttpVerb, target: string,
                headers: Headers, params: seq[(string, string)],
                cancel: CancelToken): Future[StreamResponse] {.async.} =
  ## `streamOpen`, given up after `openMs` (0: no limit) or on `cancel`.
  let abort = newAbort(openMs, cancel)
  return await guard(openMs,
                     streamOpen(client, verb, target, headers, params, cancel, abort),
                     cancel, abort)

proc stream*(client: Navi, verb: HttpVerb, target: string,
             headers = initHeaders(), params: seq[(string, string)] = @[],
             cancel: CancelToken = nil): Future[StreamResponse] {.async.} =
  ## Open a streaming response: perform the request, follow redirects and digest
  ## auth to the final response, and return a handle whose status/headers are
  ## available immediately while the body streams on demand via `each`/`drain`.
  ##
  ## Unlike `request`, this does NOT throw on a non-2xx status (inspect `status`),
  ## and middleware is not applied. Redirect/digest hops are closed. Consume the
  ## returned handle with `each`/`drain`, or `close` it to skip the body.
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
  let totalMs = client.config.totalMs
  # The whole-exchange deadline starts before the open, so the open and the body
  # reads share ONE total budget, just as sync's Conn.deadline (set at connect)
  # persists from connect through the body.
  let deadline = getMonoTime() + initDuration(milliseconds = totalMs)
  let handle = await client.openWithin(totalMs, verb, target, headers, params, cancel)
  if totalMs > 0:
    handle.deadline = deadline
    handle.bounded = true
  return handle

proc remainingMs(sr: StreamResponse): int =
  ## Milliseconds left on the whole-exchange deadline for a body read; a positive
  ## value to guard the read by, or <= 0 once the budget is spent (the caller raises
  ## TimeoutError). `int.high` when unbounded (no totalMs), meaning "do not bound".
  if not sr.bounded: return int.high
  result = (sr.deadline - getMonoTime()).inMilliseconds.int
  if result <= 0: result = 0    # spent; the caller turns this into a timeout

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
      result = await sr.mux.readChunk(sr.sid)
      if result.len == 0:                 # stream ended; readChunk dropped it
        sr.phase = spDrained
        disarm(sr.guard)
    except CatchableError:
      if sr.phase == spOpen: sr.phase = spDrained
      disarm(sr.guard)                    # readChunk dropped the stream; mux stays up
      raise
  of skH1:
    try:
      result = h1ReadChunk(sr.transport, sr.parser, sr.capped)
      if result.len == 0:                 # end of body: we own the teardown now
        sr.phase = spDrained
        disarm(sr.guard)
        if not (sr.parser.keepAliveAfter() and
                pushIdle(sr.client.pool, sr.key, PooledConn[Conn](transport: sr.transport))):
          await close(sr.transport)
    except CatchableError:
      if sr.phase == spOpen: sr.phase = spDrained
      disarm(sr.guard)
      await close(sr.transport)
      raise
  of skH3:
    when defined(naviHttp3):
      # h3 body arrives raw; apply the same streamed decode + size-cap as h1, then
      # free the stream at EOF (a reset surfaces as an error). The mux stays live.
      try:
        while true:
          let raw = await sr.qc.readStreamBody(sr.h3sid)
          if raw.len == 0:                # EOF
            sr.phase = spDrained
            disarm(sr.guard)
            let wasReset = sr.qc.streamWasReset(sr.h3sid)
            let tooLarge = sr.qc.streamTooLarge(sr.h3sid)          # before freeStream
            let lengthBad = sr.qc.streamLengthMismatch(sr.h3sid)  # before freeStream
            sr.qc.freeStream(sr.h3sid)
            if tooLarge:
              raise newException(ResponseTooLargeError,
                "navi: response exceeded maxResponseBytes")
            if wasReset: raise newException(IOError, "navi: http/3 stream reset")
            if lengthBad: raise newException(IOError, h3BodyLengthErr)
            if not sr.capped.streamComplete:   # compressed stream cut short mid-decode
              raise newException(IOError, truncatedBodyErr)
            return ""
          let decoded = sr.capped.feed(raw,
            if sr.capped.encodingResolved: "" else: sr.resp.headers.get("content-encoding"))
          if decoded.len == 0: continue   # decoder buffered input; pull more
          return decoded
      except CatchableError:
        if sr.phase == spOpen: sr.phase = spDrained
        disarm(sr.guard)
        sr.qc.freeStream(sr.h3sid)
        raise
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
    # Budget already spent before this read: tear down as a timed-out read would
    # (readChunkRaw's own except arm does this on a guard-raised timeout), then raise.
    if sr.phase == spOpen: sr.phase = spDrained
    case sr.kind
    of skH1:
      disarm(sr.guard); await close(sr.transport)
    of skH2:
      disarm(sr.guard); await sr.mux.abandon(sr.sid)
    of skH3:
      when defined(naviHttp3):
        disarm(sr.guard); sr.qc.freeStream(sr.h3sid)
      else: discard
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
    let hook = onAbort(abort, sr.mux.dropStream(sr.sid))
    defer: abort.disarmHook(hook)
    try:
      # `guard` is generic over the guarded future's result and has no void arm, so
      # give the drain a bool result to bound it by the remaining budget.
      proc drainH2(): Future[bool] {.async.} =
        await sr.mux.drainDownload(sr.sid, sink); return true
      if guarded: discard await guard(budget, drainH2(), sr.cancel, abort)
      else: discard await drainH2()
      sr.phase = spDrained                 # drainDownload freed the stream
    except CatchableError:
      sr.phase = spDrained                 # ...on error too, so the guard won't double-free
      raise
  of skH1:
    let hook = onAbort(abort, shutdownConn(sr.transport))
    defer: abort.disarmHook(hook)
    try:
      var keep = false
      proc drainH1(): Future[bool] {.async.} =
        h1DrainBody(sr.transport, sr.parser, sink, keep, sr.decompress, sr.cap); return true
      if guarded: discard await guard(budget, drainH1(), sr.cancel, abort)
      else: discard await drainH1()
      sr.phase = spDrained
      abort.disarmHook(hook)          # before the connection can serve anyone else
      if not (keep and pushIdle(sr.client.pool, sr.key, PooledConn[Conn](transport: sr.transport))):
        await close(sr.transport)
    except CatchableError:
      if sr.phase == spOpen: sr.phase = spDrained
      await close(sr.transport)
      raise
  of skH3:
    when defined(naviHttp3):
      # Reuse readChunk's decode/cap/free per chunk; it sets `drained` at EOF. The
      # sink is a bare closure (no chronos raises annotation); navi's contract is it
      # raises at most CatchableError -- discharge chronos's strict effects here, as
      # drainDownload does. `readChunk` frees the stream on its own error/EOF, but a
      # SINK error escapes it while the guard is already disarmed (above), so free the
      # stream here too or it leaks on the shared connection (mirrors skH1/skH2).
      try:
        while true:
          let chunk = await sr.readChunk()
          if chunk.len == 0: break
          {.cast(gcsafe).}:
            {.cast(raises: [CatchableError]).}:
              await sink(chunk)
      except CatchableError:
        if sr.phase == spOpen:
          sr.phase = spDrained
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

