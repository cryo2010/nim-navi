## navi — JavaScript (fetch) entry point.
##
##   import navi/js
##
##   proc main() {.async.} =
##     let api = newNavi()
##     let res = await api.get("https://example.com")
##     echo res.status, " ", res.data
##   discard main()
##
## Runs only on the JavaScript backend (`nim js`). `fetch` handles TLS, HTTP
## version negotiation, redirects, and body decoding; navi layers on request
## building, hooks, retries, and throw-on-non-2xx. There is no connection pool
## (the runtime owns connections). Cookies persist automatically: navi keeps a
## jar wherever there is no browser cookie store (Node, Deno, Bun, Workers), and
## leaves it to the browser otherwise. Nothing to configure.
##
## Limitations vs the native backends: `config.http` is ignored (the runtime picks
## the HTTP version, and may well use h2/h3), and `res.httpVersion` is always `""`
## because `fetch` does not expose the negotiated version -- cross-backend code that
## branches on `res.httpVersion` must treat `""` as "unknown", not as HTTP/1.1.

when not defined(js):
  {.error: "navi/js requires the JavaScript backend; compile with `nim js` " &
           "(import `navi` for the native sync client).".}

import std/[asyncjs, jsffi, options]
from std/strutils import startsWith, toLowerAscii
import navi/private/entryguard
import navi/proto/sse
import navi/core/public
import navi/core/cancel          # armHook, disarmHook
export sse.SseEvent, sse.defaultSseMinRetryMs
import navi/core/retry
import navi/core/[sinkgate, exchange]
from navi/core/request import attach, raiseHttpError
import navi/backend/js
import navi/backend/jsws

claimEntry("navi/js")
export public, asyncjs
export jsws.WebSocket, jsws.WsMessage, jsws.WsMessageKind,
       jsws.send, jsws.receive, jsws.close, jsws.closeNormal, jsws.closeGoingAway,
       jsws.closeProtocolError, jsws.closeMessageTooBig, jsws.closeNoStatus,
       jsws.closeAbnormal, jsws.WsMessageTooLarge,
       jsws.WsReader, jsws.WsWriter, jsws.stream, jsws.streamBinary, jsws.each,
       jsws.readChunk, jsws.drain, jsws.write

type
  NaviContext* = ref object
    ## Carried through the middleware chain. A middleware reads and mutates it,
    ## then `await ctx.next()` runs the rest of the chain (which fills `res`).
    req*: Request            ## the outgoing request; modify it before `next`
    res*: Response           ## the response; set by `next`, adjust it after
    clientv: Navi            ## the owning client (see `client`); a shared ref
    cancel: CancelToken      ## caller's cancellation token, or nil
    idx: int                 ## index of the next middleware to run
    userSink: BodySink       ## wrapped gated response sink (nil for a buffered call)
    gate: SinkGate           ## the sink's delivery gate (nil for a buffered call)
    exchange: Exchange       ## for navi's own middleware
    deadline: RetryDeadline  ## `timeouts.total`, for all that the chain does together
  NaviMiddleware* = proc(ctx: NaviContext): Future[void] {.closure.}
    ## A middleware step; may be async. A closure, so it can capture: read/modify
    ## `ctx.req`, `await ctx.next()` to proceed -- or skip it to short-circuit --
    ## then read/modify `ctx.res`. Write it as a plain `{.async.}` proc; a factory
    ## `proc bearer(token): NaviMiddleware` closes over per-instance config. (No
    ## `gcsafe` here: JS is single-threaded, and requiring it would reject an
    ## awaiting middleware; the native backends add it where it means something.)

  NaviConfig* {.requiresInit.} = object of NaviConfigBase
    ## `requiresInit`: build it with `initNaviConfig()`, not a bare `NaviConfig(...)`.
    middleware*: seq[NaviMiddleware]

  Navi* = ref object
    config*: NaviConfig
      ## The client's live configuration. Mutate it to reconfigure between
      ## requests, e.g. `client.config.headers["authorization"] = "Bearer " & tok`;
      ## the change applies from the next request on. (The runtime owns
      ## connections, so `tls` and `http` are handled by `fetch`, and a `proxy` is
      ## refused by `newNavi`.)
    jar: CookieJar          ## kept off-browser; nil in a browser (its store owns cookies)

proc initNaviConfig*(): NaviConfig =
  ## The only way to build a config (`NaviConfig` requires every field). Safe
  ## defaults, minus decompression: the browser decodes bodies and forbids the
  ## Accept-Encoding request header, so navi does not add it. TLS and HTTP version
  ## negotiation are the runtime's (so `http` is unused here).
  NaviConfig(
    prefixUrl: "", headers: initHeaders(), http: {}, tls: defaultTls(),
    decompress: false, throwHttpErrors: true, maxRedirects: 20,
    retry: defaultRetryPolicy(), maxResponseBytes: 0, expectContinueMs: 0,
    auth: Auth(), proxy: "", unixSocket: "",
    maxIdleConns: 0, maxIdleConnsPerHost: 0, idleConnTimeout: 0,
    h2StreamWindow: 0, h2ConnWindow: 0,
    timeouts: Timeouts(), resolvedProxy: nil, middleware: @[])

# A browser owns the cookie store (and hides Set-Cookie from fetch); Node, Deno,
# Bun, and Workers do not, so navi keeps the jar there. `document` exists only in
# a browser document context.
proc inBrowser(): bool {.importjs: "(typeof document !== 'undefined')".}

proc checkUnsupported(cfg: NaviConfig) =
  ## The js backend uses `fetch`, which can neither dial a Unix socket path nor be
  ## told which proxy to use.
  if cfg.unixSocket.len > 0:
    raise newException(ValueError,
      "navi: Unix domain sockets are not supported on the js backend")
  # Ignoring it would send every request around the proxy without a word (#483).
  if cfg.proxy.len > 0:
    raise newException(ValueError,
      "navi: config.proxy is not supported on the js backend, where fetch owns the " &
      "connection; configure the proxy in the runtime")

proc newNavi*(config = initNaviConfig()): Navi =
  checkUnsupported(config)
  result = Navi(config: config)
  if not inBrowser(): result.jar = newCookieJar()

proc extend*(client: Navi, config: NaviConfig): Navi =
  var merged = mergeBase(client.config, config)
  merged.middleware = client.config.middleware & config.middleware
  checkUnsupported(merged)
  result = Navi(config: merged)
  if not inBrowser(): result.jar = newCookieJar()

proc close*(client: Navi) =
  ## No-op: the browser/runtime owns connections. Present for API symmetry with
  ## the native backends.
  discard

proc clearTlsSecrets*(client: Navi) =
  ## Empty the TLS key material in this client's config (`tls.password`,
  ## `tls.keyPem`, `tls.certPem`), for parity with the native clients (#438) so
  ## that cross-backend code can call it unconditionally.
  ##
  ## It drops the strings and nothing more. `fetch` owns TLS here, so navi never
  ## reads those fields on this backend and there is no context to build before the
  ## wipe; and a JS string is an engine-managed value with no buffer navi can
  ## overwrite, so the engine's copies are beyond reach (see `cleanse`). Never
  ## raises, where the native clients can raise from the context build they do
  ## first.
  clearTlsSecrets(client.config.tls)

# --- request core (wrapped by middleware in request/stream) ---
proc deliverWhole(resp: Response, sink: BodySink): Future[Response] {.async.} =
  ## `resp` after the caller's sink got its buffered body in one call. As with one that
  ## was streamed, `body` is empty then, and `bodyTruncated` set if the sink stopped.
  var resp = resp
  let bytes = bytesOfBody(resp.body)   # one array copy, not a char at a time
  resp.body = ""
  try: await sink(bytes)
  except SinkStopSignal: resp.bodyTruncated = true
  return resp

proc runCore(client: Navi, req0: Request, cancel: CancelToken,
             userSink: BodySink, gate: SinkGate,
             deadline: RetryDeadline): Future[Response] {.async.} =
  ## The innermost `next`: buffered request with the policy navi owns here (cookie
  ## jar, retries with backoff, size cap, throw-on-non-2xx). Redirects and decoding
  ## are the runtime's. `userSink`/`gate` (when set) stream the FINAL response body to
  ## the caller's gated sink. `deadline` is that of the whole call, whichever `next`
  ## this is.
  var resp: Response
  var attempt = 0
  var replayed = false   # this attempt's one transport-level replay is spent
  let policy = client.config.retry
  if gate != nil:
    # js uploads are buffered (fetch cannot stream), so a js request body is always
    # replayable; redirects/digest are the runtime's, so those mirrors stay inert.
    gate.retryReplayable = true
    gate.retryVerb = req0.verb
    gate.policy = policy
    gate.wantsThrow = client.config.wantsThrow
    gate.http = client.config.http
  while true:
    throwIfCancelled(cancel)
    if gate != nil: gate.attempt = attempt
    if deadline.isSpent: raiseTotalTimeout(client.config)
    var failed = false
    var req = req0            # a new one each time, for the cookies the jar has by now
    if not client.jar.isNil: applyCookies(client.jar, req)
    try:
      # `fetch` can only bound a whole try, via `AbortSignal.timeout`: by what is left of
      # `total`, or by the per-attempt cap (#375) if that is smaller. An abort is caught
      # below and retried under the normal policy while `total` allows it, matching the
      # native backends' retryable per-attempt timeout.
      let fetchMs = effectiveAttemptMs(deadline.attemptBudgetMs, client.config.attemptMs)
      resp = await fetchExchange(req, nil, fetchMs, cancel,
                                 client.config.maxResponseBytes, userSink, gate)
    except CatchableError as e:
      throwIfCancelled(cancel)   # a cancel is not a retryable failure
      # A half-delivered gated body must never be re-issued (double-feed): once the
      # sink has been fed, propagate rather than retry.
      if gate != nil and gate.fed: raise
      # The native engine replays a request whose pooled connection died before any
      # response began on a fresh connection, once, outside the retry budget. The
      # runtime owns the pool here, but a socket-level `fetch` rejection is that same
      # keep-alive race (`KeepAliveRaceError`, see backend/js `fetchRejected`) and the
      # runtime discards the dead socket, so mirror it: one immediate replay when it is
      # safe (`replayableAfterError`: an idempotent method or an Idempotency-Key; RFC
      # 9110 9.2.2). js request bodies are always buffered, hence replayable.
      if not replayed and isReplayClassError(e) and replayableAfterError(req, e):
        replayed = true
        continue
      # Then the policy loop, as on native: an idempotent verb via `isRetryableVerb`,
      # any verb when `replayableAnyMethod` holds (a keyed keep-alive race).
      if not shouldRetryAfterError(attempt, true, replayableAnyMethod(req, e),
                                   req.verb, policy):
        raise   # not retryable: propagate the fetch error
      failed = true
    if not failed and not client.jar.isNil:
      storeCookies(client.jar, req.url, resp)
    if not failed and
       not (attempt < policy.limit and isRetryableVerb(req.verb, policy) and
            isRetryableStatus(resp.status, policy)):
      break
    inc attempt
    replayed = false
    # When the budget does not reach for another try: the last response if there is one.
    let backoff = backoffWithinDeadline(deadline, backoffMs(attempt, resp, policy))
    if backoff < 0:
      if not failed: break
      raiseTotalTimeout(client.config)
    await sleep(backoff)
  enforceMaxResponse(resp, client.config.maxResponseBytes)
  if client.config.wantsThrow and not resp.ok:
    raiseHttpError(req0, resp)     # HttpError carries the buffered body
  # Delivery-rule fallback: deliver a surfaced final body that was buffered (a gate
  # miss, e.g. a retry-budget-exhausted final with throwHttpErrors off) to the sink in
  # one call, then clear it. Mirrors the native engine fallback. The buffered body came
  # from `.text()`, so this shares that path's text lossiness (the streamed sink path
  # above stays binary-clean); a gate miss on js is the rare exception, not the norm.
  if not userSink.isNil and resp.body.len > 0 and not resp.bodyTruncated:
    resp = await resp.deliverWhole(userSink)
  result = resp

proc client*(ctx: NaviContext): Navi = ctx.clientv
  ## The client handling this request (e.g. to read `ctx.client.config`).

proc cookies*(client: Navi): seq[StoredCookie] =
  ## A read-only snapshot of the client's cookie jar, for inspection/debugging:
  ## every cookie currently stored (all origins). In a browser the runtime owns
  ## the cookie store and navi keeps no jar, so this is always empty there; off the
  ## browser (Node/Deno/Bun/Workers) it reflects navi's jar. Expired-but-not-yet-
  ## pruned entries are included; `StoredCookie.expires` reveals staleness.
  if client.jar.isNil: return @[]
  for c in client.jar: result.add c

proc next*(ctx: NaviContext): Future[void] {.async.} =
  ## Run the rest of the chain: the next middleware, or -- once they are
  ## exhausted -- the request itself. The outcome lands in `ctx.res`.
  let mws = ctx.clientv.config.middleware
  if ctx.idx >= mws.len:
    ctx.req.attach ctx.exchange
    ctx.res = await runCore(ctx.clientv, ctx.req, ctx.cancel, ctx.userSink, ctx.gate,
                            ctx.deadline)
  else:
    let m = mws[ctx.idx]
    inc ctx.idx
    await m(ctx)

proc runChain(ctx: NaviContext): Future[Response] {.async.} =
  await ctx.next()
  # The sink gets a body that a middleware put there, `mw.cache` for one, as it would
  # one from the network (the engine's `deliverRest` on the native clients).
  if not ctx.userSink.isNil and not ctx.gate.fed and ctx.res.body.len > 0:
    ctx.res = await ctx.res.deliverWhole(ctx.userSink)
  return ctx.res

proc wrapSink(s: GatedBodySink, gate: SinkGate): BodySink =
  ## Adapt a caller's gated js sink into the internal `BodySink` (`seq[byte]`) the
  ## fetch drain awaits: mark the gate as fed before each delivery, and raise a
  ## `SinkStopSignal` on a `false` result (which aborts the fetch body). Nil in -> nil.
  if s.isNil: return nil
  result = proc(data: seq[byte]): Future[void] {.async.} =
    gate.fed = true
    if not (await s(data)):
      raise newException(SinkStopSignal, "navi: sink requested early stop")

proc wrapSink(s: BodySink, gate: SinkGate): BodySink =
  ## Adapt a caller's void js sink (always continue) into the internal `BodySink`,
  ## marking the gate as fed before each delivery. Nil in -> nil out.
  if s.isNil: return nil
  result = proc(data: seq[byte]): Future[void] {.async.} =
    gate.fed = true
    await s(data)

proc bufferBody(body: ResolvedBody, asyncStream: AsyncBodyProducer):
    Future[ResolvedBody] {.async.} =
  ## `body` with a producer drained into a full string, since `fetch` cannot reliably
  ## stream an upload.
  var resolved = body
  if asyncStream != nil:
    # Async producer: drain it (awaiting each chunk) into a buffered body. fetch
    # cannot stream an upload, so this is the js analog of the native awaited send.
    var buffered = ""
    while true:
      let chunk = await asyncStream()
      if chunk.len == 0: break
      buffered.add chunk
    resolved = ResolvedBody(typed: true, content: buffered)
  elif resolved.stream != nil:
    var buffered = ""
    let stream = resolved.stream
    while true:
      let chunk = stream()
      if chunk.len == 0: break
      buffered.add chunk
    resolved.content = buffered
    resolved.stream = nil
  return resolved

proc requestResolved(client: Navi, verb: HttpVerb, target: string,
                     headers: Headers, body: ResolvedBody,
                     form: seq[(string, string)],
                     params: seq[(string, string)],
                     cancel: CancelToken,
                     trailers: Headers,
                     asyncStream: AsyncBodyProducer = nil,
                     userSink: BodySink = nil,
                     gate: SinkGate = nil): Future[Response] {.async.} =
  ## `fetch` cannot reliably stream a request body (`ReadableStream` +
  ## `duplex: "half"` support is uneven across runtimes), so a streamed body
  ## (`BodyProducer`, closure `BodyIterator`, or an `AsyncBodyProducer`) is
  ## **buffered**: its producer is drained into a full body before sending. The
  ## iterator wrapper only returns "" at the true end of body, so buffering cannot
  ## truncate it. `trailers` are rejected: `fetch` cannot send request trailers.
  if trailers.len > 0:
    raise newException(ValueError,
      "navi: request trailers are not supported on the js backend (fetch cannot send them)")
  let resolved = await bufferBody(body, asyncStream)
  let req = buildRequest(client.config, verb, target, headers, resolved,
                         form, params)
  let deadline = initRetryDeadline(client.config.totalMs)
  if client.config.middleware.len == 0:
    return await runCore(client, req, cancel, userSink, gate, deadline)
  let ctx = NaviContext(req: req, clientv: client, cancel: cancel,
                        userSink: userSink, gate: gate, deadline: deadline,
                        exchange: newExchange(cancel, not userSink.isNil))
  return await runChain(ctx)

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers = initHeaders(), body: B = "",
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Future[Response] =
  ## Perform a request; configured middleware wraps the whole call. `body` is
  ## dispatched by type: a `string` is the raw body, a `JsonNode` is sent as JSON,
  ## a `Multipart` as multipart/form-data, a `BodyProducer` or closure
  ## `BodyIterator` streams a chunked upload (buffered on js; see below), and any
  ## other value is serialized to JSON. `form` encodes a urlencoded body and is
  ## outranked by a typed `body`. An `AsyncBodyProducer` (`proc(): Future[string]`)
  ## streams a chunked upload on the native async backends; on js `fetch` cannot
  ## stream an upload, so it is drained (awaited chunk by chunk) into a buffered body,
  ## like the sync `BodyProducer`. `params` are appended to the URL query; `cancel`
  ## aborts the fetch.
  when B is AsyncBodyProducer:
    requestResolved(client, verb, target, headers, ResolvedBody(), form, params,
                    cancel, trailers, asyncStream = body)
  else:
    requestResolved(client, verb, target, headers, toBody(body), form, params,
                    cancel, trailers)

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers: Headers, body: B, sink: GatedBodySink,
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Future[Response] =
  ## Like `request`, but streams the FINAL response body to `sink` (chunks are
  ## `seq[byte]`, from the fetch `ReadableStream`) instead of buffering it into
  ## `res.body`. The policy navi owns still runs (retries, throw-on-non-2xx,
  ## middleware); only the surfaced response's body reaches the sink. `sink` returns
  ## `bool`: `false` stops the download early -- the fetch body is aborted and the
  ## request returns normally with `res.body == ""` and `res.bodyTruncated == true`.
  let gate = newSinkGate()
  when B is AsyncBodyProducer:
    requestResolved(client, verb, target, headers, ResolvedBody(), form, params,
                    cancel, trailers, body, wrapSink(sink, gate), gate)
  else:
    requestResolved(client, verb, target, headers, toBody(body), form, params,
                    cancel, trailers, nil, wrapSink(sink, gate), gate)

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers: Headers, body: B, sink: BodySink,
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Future[Response] =
  ## Like the gated `request` overload, but `sink` is a void `BodySink` (always
  ## continue): the FINAL response body streams to it and cannot be stopped early.
  let gate = newSinkGate()
  when B is AsyncBodyProducer:
    requestResolved(client, verb, target, headers, ResolvedBody(), form, params,
                    cancel, trailers, body, wrapSink(sink, gate), gate)
  else:
    requestResolved(client, verb, target, headers, toBody(body), form, params,
                    cancel, trailers, nil, wrapSink(sink, gate), gate)

# --- Streaming downloads (pull-based handle) ---

type
  StreamResponseObj = object
    ## The response of a streaming request: status/headers are available
    ## immediately while the body is drained on demand from the fetch
    ## `ReadableStream`. There is no connection pool here (the runtime owns
    ## connections); `close` aborts an undrained body so the runtime frees it.
    resp: Response             ## header snapshot (status/headers; empty body)
    client: Navi
    res: JsObject              ## the fetch Response (body still unread)
    controller: JsObject       ## AbortController for the body stream
    cancel: CancelToken
    hook: int                  ## `abortBody` on `cancel`, until the body is done
    cap: int
    phase: StreamPhase         ## spOpen -> spDrained (body fully read, or failed) or
                               ## spClosed (aborted without draining); see StreamPhase
    failed: ref CatchableError ## the error that ended the body; see `failWith`
    reader: JsObject           ## body ReadableStream reader (lazy, for readChunk)
    readerReady: bool
    seen: int
  StreamResponse* = ref StreamResponseObj

# No `=destroy` on the js backend: Nim's JavaScript backend does not run Nim
# destructors deterministically (the JS engine's GC owns object lifetime), so a
# backstop would not fire. Call `close` explicitly for a stream you open but will
# not fully read; otherwise the runtime reclaims the response on GC.

proc close*(sr: StreamResponse): Future[void] {.async.} =
  ## Dispose a streaming handle whose body will not be drained: aborts the fetch
  ## body stream so the runtime frees the connection. Idempotent; a no-op once the
  ## body has been drained. Async for parity with the native backends' `close`.
  if sr.phase != spOpen: return
  sr.phase = spClosed
  sr.cancel.disarmHook(sr.hook)
  abortBody(sr.controller)

proc status*(sr: StreamResponse): int = sr.resp.status
  ## The response status code, available before the body is drained.
proc reason*(sr: StreamResponse): string = sr.resp.reason
proc httpVersion*(sr: StreamResponse): string = sr.resp.httpVersion
proc headers*(sr: StreamResponse): Headers = sr.resp.headers
proc ok*(sr: StreamResponse): bool = sr.resp.ok
  ## Whether the status is 2xx (checked by the caller; the pull API never throws).

proc trailers*(sr: StreamResponse): Headers = initHeaders()
  ## Always empty here: `fetch` does not expose response trailers.
proc bodySent*(sr: StreamResponse): bool = true
  ## Whether the whole request body was sent. Always true here: the body is buffered and
  ## goes out with the request, so there is no upload left to be cut short.

proc streamResolved(client: Navi, verb: HttpVerb, target: string, headers: Headers,
                    params: seq[(string, string)], cancel: CancelToken,
                    body: ResolvedBody, hasTrailers: bool,
                    asyncStream: AsyncBodyProducer = nil): Future[StreamResponse]
                    {.async.} =
  ## `stream` with its body argument resolved, as `requestResolved` is to `request`.
  if hasTrailers:
    raise newException(ValueError,
      "navi: request trailers are not supported on the js backend (fetch cannot send them)")
  throwIfCancelled(cancel)
  let resolved = await bufferBody(body, asyncStream)
  throwIfCancelled(cancel)             # a producer may have taken its time
  var rq = buildRequest(client.config, verb, target, headers, resolved, params = params)
  if not client.jar.isNil: applyCookies(client.jar, rq)
  let budgetMs = client.config.streamMs
  let (res, controller) = await fetchOpen(rq, budgetMs, cancel)
  let hook = cancel.armHook(proc() {.gcsafe, raises: [].} = abortBody(controller))
  let handle = StreamResponse(resp: headerSnapshot(res), client: client, res: res,
    controller: controller, cancel: cancel, hook: hook, cap: client.config.maxResponseBytes)
  if not client.jar.isNil: storeCookies(client.jar, rq.url, handle.resp)
  return handle

proc stream*[B](client: Navi, verb: HttpVerb, target: string,
                headers = initHeaders(), params: seq[(string, string)] = @[],
                cancel: CancelToken = nil, body: B = "",
                trailers = initHeaders(),
                trailersAtEnd: TrailerProducer = nil): Future[StreamResponse] =
  ## Open a streaming response: fetch and resolve status/headers, returning a
  ## handle whose body streams on demand via `each`/`drain`. Does NOT throw on a
  ## non-2xx status (inspect `status`), and middleware is not applied. Redirects,
  ## body decoding, and the cookie store are the runtime's here, as for `request`.
  ##
  ## The verb-named sugar `api.stream.get(target)` (and the six other verbs) forwards
  ## here; this verb-as-argument form is the full-control layer, as `request` is to
  ## the buffered verb helpers.
  ##
  ## `body` is dispatched by type as in `request`. `fetch` cannot reliably stream an
  ## upload, so a producer is drained into memory first, and the response starts only
  ## after the whole body has been sent (the native clients are full duplex). `trailers`
  ## and `trailersAtEnd` are rejected with `ValueError`, as `request` rejects trailers.
  let hasTrailers = trailers.len > 0 or trailersAtEnd != nil
  when B is AsyncBodyProducer:
    streamResolved(client, verb, target, headers, params, cancel, ResolvedBody(),
                   hasTrailers, body)
  else:
    streamResolved(client, verb, target, headers, params, cancel, toBody(body),
                   hasTrailers)

proc failWith(sr: StreamResponse, e: ref CatchableError) =
  ## End the body with an error and raise it, as every later read does too: the body is
  ## incomplete, and an empty chunk would say the opposite.
  if sr.phase == spOpen:
    sr.phase = spDrained
    sr.cancel.disarmHook(sr.hook)
    abortBody(sr.controller)
  var seen = e
  if sr.cancel.cancelled and not (e of RequestCancelledError):
    seen = newException(RequestCancelledError, "navi: request cancelled")
  if sr.phase != spClosed: sr.failed = seen
  raise seen

proc unreadable(sr: StreamResponse): ref CatchableError =
  ## Why there is nothing more to read.
  if sr.failed != nil: sr.failed
  else: newException(IOError, "navi: stream already drained or closed")

proc readChunk*(sr: StreamResponse): Future[seq[byte]] {.async.} =
  ## Pull the next body chunk as bytes, or an empty seq once the body is fully read.
  ## On js the runtime owns connections, so there is no pool return; drop or `close` an
  ## unfinished handle to free it. Chunks are `seq[byte]` (from a JS Uint8Array), as
  ## with the js sink.
  ##
  ## An error ends the body: a cap breach, a reset, a timeout, a cancellation. So an empty
  ## seq is only ever the real end of it: a read after an error raises that error again. A
  ## handle that the caller has closed gives an empty one.
  if sr.phase != spOpen:
    if sr.failed != nil: raise sr.failed
    return newSeq[byte](0)
  try:
    throwIfCancelled(sr.cancel)
    if not sr.readerReady:
      sr.reader = bodyReader(sr.res)
      sr.readerReady = true
    var bytes = await readOne(sr.reader)
    if bytes.len == 0:                      # end of body
      if sr.phase == spOpen: sr.phase = spDrained
      sr.cancel.disarmHook(sr.hook)
      return bytes
    sr.seen += bytes.len
    if sr.cap > 0 and sr.seen > sr.cap:
      raise newException(ResponseTooLargeError,
        "navi: response exceeded maxResponseBytes")
    return bytes
  except CatchableError as e: sr.failWith(e)

proc drain*(sr: StreamResponse, sink: BodySink): Future[void] {.async.} =
  ## Deliver the response body to `sink` as it arrives (size-capped), awaiting it
  ## per chunk so a slow sink paces reads from the stream. Consumes the handle:
  ## call once. On error the body is aborted and the error re-raised. Prefer
  ## the `each` template for the common case.
  if sr.phase != spOpen: raise sr.unreadable
  while true:
    let chunk = await sr.readChunk()
    if chunk.len == 0:
      if sr.phase == spClosed: raise sr.unreadable      # by the sink
      break
    try: await sink(chunk)
    except CatchableError as e: sr.failWith(e)

template each*(sr: StreamResponse; chunk, body: untyped): untyped =
  ## Drain the streaming body, running `body` for each chunk with `chunk` bound to
  ## it. On js `chunk` is a `seq[byte]` (chunks come from a JS `Uint8Array`), unlike
  ## the native backends' `string`. The outer `await` is baked in:
  ##   let res = await api.stream.get(url)
  ##   res.each(chunk): total += chunk.len
  ##
  ## `body` runs as a proc, so `break`/`continue`/`return` cannot escape the loop
  ## from inside it. To stop early, don't call `each` and `close` the handle.
  await sr.drain(proc(chunk: seq[byte]): Future[void] {.async.} = body)

# --- Server-Sent Events (text/event-stream) ---

type
  SseStreamObj = object
    ## A first-class SSE stream over fetch. Pulls parsed events via `next`/`each`,
    ## reconnecting transparently (Last-Event-ID + the server's retry:) unless
    ## `reconnect` is off. Uses fetch directly (not the byte `StreamResponse`), so
    ## chunks are decoded as UTF-8 text, and supports any verb/headers unlike the
    ## platform EventSource.
    client: Navi
    req: Request
    reconnect: bool
    baseRetryMs: int
    retryMs: int
    minRetryMs: int           ## floor under every delay (a retry: 0 cannot spin us)
    maxRetryMs: int
    sawEvent: bool            ## the current connection delivered at least one event
    res: JsObject             ## current fetch Response
    controller: JsObject      ## AbortController for the current body
    reader: JsObject          ## its ReadableStream reader
    decoder: JsObject         ## a streaming TextDecoder
    haveConn: bool
    parser: SseParser
    started: bool
    closed: bool
    failed: ref CatchableError  ## what ended the stream, if it was an error
    cancel: CancelToken
  SseStream* = ref SseStreamObj

proc openConn(s: SseStream): Future[void] {.async.} =
  ## (Re)open the fetch stream and require a 200 text/event-stream response.
  s.parser.reset()
  var req = s.req
  let lid = s.parser.lastEventId()
  if lid.len > 0: req.headers["last-event-id"] = lid
  let (res, controller) = await fetchOpen(req, 0, s.cancel)   # no total timeout: long-lived
  let snap = headerSnapshot(res)
  if snap.status != 200:
    abortBody(controller)
    raise newException(IOError, "navi: SSE got status " & $snap.status &
      " (expected 200)")
  if not snap.headers.get("content-type").toLowerAscii.startsWith("text/event-stream"):
    let ct = snap.headers.get("content-type")
    abortBody(controller)
    raise newException(IOError,
      "navi: SSE expected Content-Type text/event-stream, got '" & ct & "'")
  s.res = res
  s.controller = controller
  s.reader = bodyReader(res)
  s.decoder = newTextDecoder()
  s.haveConn = true

proc sse*(client: Navi, target: string, verb = GET,
          headers = initHeaders(), body = "",
          params: seq[(string, string)] = @[],
          lastEventId = "", reconnect = true,
          retryMs = 3000, maxRetryMs = 30_000,
          minRetryMs = defaultSseMinRetryMs,
          cancel: CancelToken = nil): Future[SseStream] {.async.} =
  ## Open a Server-Sent Events stream over fetch. The initial response is validated
  ## up front (a non-200 or non `text/event-stream` response raises). Consume with
  ## `next` (none at end) or `each` (a real loop, so break/return work). Reconnects
  ## transparently on a drop, resending Last-Event-ID and honoring the server's
  ## retry: (backoff to `maxRetryMs`), unless `reconnect` is false. Redirects,
  ## cookies, and decoding are the runtime's, as elsewhere on js.
  ##
  ## The stream runs on the caller's client (it always has here, since `fetch` owns
  ## connections and the runtime pools them), so it shares the client's config and
  ## cookie jar, matching the native clients since #466.
  ##
  ## `minRetryMs` floors every reconnect delay, including one the server asked for
  ## with `retry:`, so a `retry: 0` (or a server that answers 200 and closes with no
  ## events) cannot spin the reconnect loop. It is capped by `maxRetryMs`. A connect
  ## that closes without delivering an event also doubles the delay; only a connect
  ## that delivered at least one event resets it to the base.
  var h = headers
  if not h.contains("accept"): h["accept"] = "text/event-stream"
  if not h.contains("cache-control"): h["cache-control"] = "no-cache"
  let s = SseStream(
    client: client, req: buildRequest(client.config, verb, target, h, toBody(body),
                                      params = params),
    reconnect: reconnect,
    baseRetryMs: sseRetryDelay(retryMs, minRetryMs, maxRetryMs),
    retryMs: sseRetryDelay(retryMs, minRetryMs, maxRetryMs),
    minRetryMs: minRetryMs, maxRetryMs: maxRetryMs,
    parser: initSseParser(lastEventId), cancel: cancel)
  throwIfCancelled(cancel)
  await s.openConn()
  s.started = true
  return s

proc close*(s: SseStream) =
  ## Stop consuming and abort the body so the runtime frees the connection.
  ## Idempotent. Not awaitable (abort is synchronous).
  if s.closed: return
  s.closed = true
  if s.haveConn:
    abortBody(s.controller)
    s.haveConn = false

proc lastEventId*(s: SseStream): string = s.parser.lastEventId()

proc sharesConnections*(s: SseStream, client: Navi): bool = s.client == client
  ## Whether this stream runs on `client`. True for the client it was opened on: this
  ## backend has always used the caller's client, since `fetch` owns the connections.
  ## Present for parity with the native clients, where #466 made it so.

proc sharesH2Connections*(s: SseStream, client: Navi): bool = s.client == client
  ## Whether this stream's HTTP/2 connections are the ones `client`'s own requests
  ## use. True here, like the native sync backend: `fetch` owns the connections and
  ## the runtime pools them, so navi has nothing to separate. Present for parity with
  ## the async backends, which answer false (#466).

proc dropConn(s: SseStream) =
  ## Release the current connection and fold it into the reconnect delay: a connect
  ## that delivered at least one event resets the delay to the base, one that
  ## delivered none steps it up, so a server that accepts and immediately closes
  ## backs off instead of being hammered (#291).
  s.haveConn = false
  if s.sawEvent: s.retryMs = s.baseRetryMs
  else: s.retryMs = sseBackoff(s.retryMs, s.baseRetryMs, s.minRetryMs, s.maxRetryMs)
  s.sawEvent = false

proc giveUp(s: SseStream, e: ref CatchableError) =
  ## The stream is over with an error, which every later `next` raises as well: "none"
  ## would tell of a stream that ended.
  s.failed = e
  s.close()

proc next*(s: SseStream): Future[Option[SseEvent]] {.async.} =
  ## The next event, or none once the stream ends. Reconnects transparently on a
  ## drop when enabled, resending Last-Event-ID.
  ##
  ## An error ends the stream, and every later `next` raises it again: a drop with
  ## `reconnect` off, an event over `maxSseEventBytes`, and `RequestCancelledError` once
  ## the stream's `cancel` token is tripped.
  while true:
    if s.failed != nil: raise s.failed
    if s.closed: return none(SseEvent)
    let ev = s.parser.next()
    if ev.isSome:
      if s.parser.retryMs() >= 0:
        s.baseRetryMs = sseRetryDelay(s.parser.retryMs(), s.minRetryMs, s.maxRetryMs)
      s.sawEvent = true                  # this connect earned a base-delay reset
      return ev
    if not s.haveConn:
      if not s.reconnect: return none(SseEvent)
      await sleep(sseRetryDelay(s.retryMs, s.minRetryMs, s.maxRetryMs))
      try:
        throwIfCancelled(s.cancel)
        await s.openConn()
      except RequestCancelledError as e:
        s.giveUp(e)
        raise e
      except CatchableError:
        if s.closed: return none(SseEvent)
        s.retryMs = sseBackoff(s.retryMs, s.baseRetryMs, s.minRetryMs, s.maxRetryMs)
        continue
    var chunk = ""
    let controller = s.controller
    let hook = s.cancel.armHook(proc() {.gcsafe, raises: [].} = abortBody(controller))
    try:
      throwIfCancelled(s.cancel)
      chunk = await readTextChunk(s.reader, s.decoder)
    except CatchableError as e:
      if s.closed: continue                  # by `close`, under the read
      var why = e
      if s.cancel.cancelled and not (e of RequestCancelledError):
        why = newException(RequestCancelledError, "navi: request cancelled")
      if not s.reconnect or why of RequestCancelledError:
        s.giveUp(why)
        raise why
      abortBody(s.controller)
      s.dropConn()
      continue
    finally:
      s.cancel.disarmHook(hook)
    if chunk.len == 0:
      s.dropConn()
      if not s.reconnect: return none(SseEvent)
      continue
    try:
      s.parser.feed(chunk)
    except CatchableError as e:
      # A maxSseEventBytes breach leaves a parse state that is of no use, so it ends the
      # stream, and with it the runtime's connection.
      s.giveUp(e)
      raise e

template each*(s: SseStream; ev, body: untyped): untyped =
  ## Consume events until the stream ends, binding `ev` to each `SseEvent`. A real
  ## loop (over the awaited `next`), so break/continue/return work.
  while true:
    let evOpt = await s.next()
    if evOpt.isNone: break
    let ev = evOpt.get
    body

proc websocket*(client: Navi, url: string,
                headers = initHeaders(),
                maxMessageBytes = 0, keepAlive = 0): Future[WebSocket] =
  ## Open a WebSocket over the runtime's native `WebSocket`. Accepts `ws://` /
  ## `wss://` (or http/https, which are mapped to ws/wss). Use `send`, `receive`,
  ## and `close`. `headers` is ignored: a browser WebSocket cannot set custom
  ## handshake headers, and the runtime handles ping/pong.
  ##
  ## `maxMessageBytes` (0 = unlimited) rejects an oversized message on delivery
  ## (closing without a code: the runtime does not let a script send 1009), for parity with the native backends; the runtime has
  ## already buffered it and enforces its own limit, so this is not a memory guard.
  ## `keepAlive` is accepted for API parity but ignored: the runtime manages its own
  ## WebSocket keepalive and does not expose ping/pong.
  ##
  ## A URL with no host (`wss:///path`) raises `ValueError`, matching the native
  ## clients and `buildRequest` rather than leaving the runtime to reject it (#435).
  discard keepAlive
  var u = url
  if u.startsWith("http://"): u = "ws://" & u["http://".len .. ^1]
  elif u.startsWith("https://"): u = "wss://" & u["https://".len .. ^1]
  parseUrl(u).requireHost()
  openWebSocket(u, maxMessageBytes)

include navi/private/stream_verbs
include navi/private/verbs
