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
## version negotiation, and body decoding; navi layers on request
## building, hooks, retries, and throw-on-non-2xx. There is no connection pool
## (the runtime owns connections). Cookies persist automatically: navi keeps a
## jar, and follows redirects, wherever there is no browser cookie store (Node, Deno,
## Bun, Workers), and leaves both to the browser otherwise. Nothing to configure.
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
from navi/proto/ws import checkHandshake
import navi/core/public
from navi/core/url import parseWsUrl
from navi/core/cancel import CallEnded
export sse.SseEvent, sse.defaultSseMinRetryMs
import navi/core/[digest, redirect, retry]
import navi/core/[sinkgate, exchange]
from navi/core/cancel import armHook, disarmHook
from navi/core/request import attach, settings, callSettings, CallSettings, exchangeOf,
                              noteStart, noteRedirect, noteAnswer,
                              raiseHttpError
import navi/backend/js
import navi/backend/[jserrors, jsscope]
import navi/backend/jsws

claimEntry("navi/js")
export public, asyncjs
export jsws.WebSocket, jsws.WsMessage, jsws.WsMessageKind,
       jsws.send, jsws.receive, jsws.close, jsws.closeNormal, jsws.closeGoingAway,
       jsws.closeProtocolError, jsws.closeInvalidPayload, jsws.closeMessageTooBig,
       jsws.closeNoStatus, jsws.closeAbnormal, jsws.WsMessageTooLarge,
       jsws.WsReader, jsws.WsWriter, jsws.stream, jsws.streamBinary, jsws.each,
       jsws.readChunk, jsws.drain, jsws.write

type
  Step = ref object
    ## A middleware that is running, and what its `next` has told it.
    asked: bool              ## it has called one before
    told: bool               ## one has failed because the call is over
    pauseMs: int             ## the last wait of one that asks in vain

  NaviContext* = ref object
    ## Carried through the middleware chain. A middleware reads and mutates it,
    ## then `await ctx.next()` runs the rest of the chain (which fills `res`).
    req*: Request            ## the outgoing request; modify it before `next`
    res*: Response           ## the response; set by `next`, adjust it after
    clientv: Navi            ## the owning client (see `client`); a shared ref
    scope: Scope             ## the call: the total timeout, cancellation, `close`
    idx: int                 ## index of the next middleware to run
    userSink: BodySink       ## wrapped gated response sink (nil for a buffered call)
    gate: SinkGate           ## the sink's delivery gate (nil for a buffered call)
    exchange: Exchange       ## for navi's own middleware
    chain: seq[NaviMiddleware]  ## `config.middleware` as it was when the call began, and
    settings: CallSettings   ## the other settings; `req` is the middleware's to replace
    step: Step               ## the middleware that is running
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
    closing: CancelToken    ## tripped by `close`: ends what is under way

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

# A browser owns the cookie store. It hides Set-Cookie from fetch, and the redirects as
# well, and does not let a script set a Cookie header. Node, Deno, Bun, and Workers have no
# store and do none of this, so navi keeps the jar there and follows redirects itself:
# fetch would lose the cookies that a hop sets.
proc hasCookieStore(): bool {.importjs: """(() =>
  !new Request('http://localhost/', {headers: {cookie: 'a=b'}}).headers.has('cookie'))(@)""".}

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
  result = Navi(config: config, closing: newCancelToken())
  if not hasCookieStore(): result.jar = newCookieJar()

proc extend*(client: Navi, config: NaviConfig): Navi =
  var merged = mergeBase(client.config, config)
  merged.middleware = client.config.middleware & config.middleware
  checkUnsupported(merged)
  result = Navi(config: merged, closing: newCancelToken())
  if not hasCookieStore(): result.jar = newCookieJar()

proc close*(client: Navi) =
  ## Close the client for good. A request that the server already has goes on to its end,
  ## but whatever still has to be sent raises `ClientClosedError`: a later request, a retry,
  ## the next hop of a redirect. A `stream()` ends with that error at once, as does the
  ## opening of a WebSocket, and an event stream ends without one. An open WebSocket
  ## carries on. The connections are the runtime's.
  client.closing.cancel()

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
proc openReplayed(client: Navi, req: Request, upload: JsObject, scope: Scope,
                  credentials: cstring, cap: int): Future[Fetched] {.async.} =
  ## Send the request, a second time if the connection died before a response began.
  var replayed = false
  while true:
    if client.closing.cancelled: rethrow closed()
    try: return await open(req, upload, scope, follow = client.jar.isNil, credentials, cap)
    except CatchableError as e:
      # The native engine replays a request whose pooled connection died before any
      # response began on a fresh connection, once, outside the retry budget. The
      # runtime owns the pool here, but a socket-level `fetch` rejection is that same
      # keep-alive race (`KeepAliveRaceError`, see `caught`) and the runtime discards the
      # dead socket, so mirror it: one immediate replay when it is safe
      # (`replayableAfterError`: an idempotent method or an Idempotency-Key; RFC 9110
      # 9.2.2).
      if replayed or not isReplayable(req) or not replayableAfterError(req, e):
        rethrow e
      replayed = true

proc exchange(client: Navi, req0: Request, scope: Scope, cap: int): Future[Fetched]
             {.async.} =
  ## Send the request and return the response with its body unread. A digest challenge is
  ## answered here. Without a cookie store of the runtime this is also where cookies are
  ## applied and stored, and redirects followed.
  var req = req0.withoutBody
  var upload = uploadOf(req0.body)
  req.url = runtimeUrl(req.url)
  # A browser sends its cookies along, also to another origin. But where it does so, it keeps
  # a 401 for its own login prompt: Chrome lets the request wait for that, for ever if there
  # is none. So a request that navi is to answer the challenge of goes without (#610).
  let credentials =
    if req.settings.auth.kind == akDigest and not req.headers.contains("authorization"):
      cstring"omit"
    else: cstring"include"
  let origin = originKey(req.url)
  noteStart(req)
  var hops = 0
  var answer = ""                        # to the digest challenge of this hop
  while true:
    var sent = req
    if not client.jar.isNil: applyCookies(client.jar, sent)      # as they are by now
    if answer.len > 0: sent.headers["authorization"] = answer
    let fetched = await client.openReplayed(sent, upload, scope, credentials, cap)
    let head = fetched.head
    if not client.jar.isNil: storeCookies(client.jar, req.url, head)
    noteAnswer(sent)
    if fetched.redirected: noteRedirect(req, fetched.url)        # by the browser
    # Only the origin that the credentials were configured for gets an answer.
    if answer.len == 0 and originKey(req.url) == origin and not fetched.redirected and
       isReplayable(req):
      answer = digestAnswer(req.settings.auth, req, head)
      if answer.len > 0:
        fetched.abort()
        continue
    let location = head.headers.get("location")
    if client.jar.isNil or
       not shouldFollowRedirect(head.status, hops, req.settings.redirectLimit, location):
      return fetched
    let keepsBody = preservesBody(head.status, req.verb)
    if keepsBody and not isReplayable(req): return fetched
    if not keepsBody: upload = nil
    fetched.abort()
    let target = runtimeUrl(location, req.url)
    noteRedirect(req, target)
    req = redirectRequest(req, head.status, $target)
    req.url = target
    answer = ""                          # it was for the target of that hop
    inc hops

proc deliverWhole(resp: Response, sink: BodySink): Future[Response] {.async.} =
  ## `resp` after the caller's sink got its buffered body in one call. As with one that
  ## was streamed, `body` is empty then, and `bodyTruncated` set if the sink stopped.
  var resp = resp
  let bytes = asBytes(resp.body)
  resp.body = ""
  try: await sink(bytes)
  except SinkStopSignal: resp.bodyTruncated = true
  return resp

proc sendOnce(client: Navi, req: Request, scope: Scope, userSink: BodySink,
              gate: SinkGate): Future[Response] {.async.} =
  let fetched = await client.exchange(req, scope, req.settings.maxResponseBytes)
  return await fetched.receive(userSink, gate)

proc runCore(client: Navi, req: Request, scope: Scope,
             userSink: BodySink, gate: SinkGate): Future[Response] {.async.} =
  ## The innermost `next`: buffered request with the policy navi owns here (cookie
  ## jar, redirects, retries with backoff, size cap, throw-on-non-2xx). Decoding is the
  ## runtime's. `userSink`/`gate` (when set) stream the FINAL response body to
  ## the caller's gated sink.
  checkUnsupported(client.config)      # it may have been changed since `newNavi` (#587)
  # From here on the server has the request, which goes on to its end when the client is
  # closed, as on the native clients (#616). `openReplayed` sends no other after that.
  scope.ignore(client.closing)
  var resp: Response
  var attempt = 0
  let policy = req.settings.retry
  # A producer is drained before the request is sent, so its body could be sent again. It is
  # not, as on the native clients: code that relies on that must not send twice here (#613).
  let replayable = isReplayable(req)
  if gate != nil:
    # The mirrors of redirects and digest stay inert: `exchange` returns the last response
    # of both.
    gate.retryReplayable = replayable
    gate.retryVerb = req.verb
    gate.policy = policy
    gate.wantsThrow = req.settings.wantsThrow
    gate.http = req.settings.http
  while true:
    if gate != nil: gate.attempt = attempt
    var failed = false
    let trying = scope.within(req.settings.attemptMs)      # (#375)
    try:
      trying.check()
      resp = await trying.run(client.sendOnce(req, trying, userSink, gate))
    except CatchableError as e:
      # (The end of the call is no failure to retry: it cuts the backoff short.)
      # A half-delivered gated body must never be re-issued (double-feed): once the
      # sink has been fed, propagate rather than retry.
      if gate != nil and gate.fed: rethrow e
      # The same request would be refused again, and get the same response.
      if e of ValueError or e.isFinal: rethrow e
      if not shouldRetryAfterError(attempt, replayable, req.verb, policy):
        rethrow e   # not retryable: propagate the fetch error
      failed = true
    finally:
      trying.done()
    if not failed and
       not shouldRetryAfterResponse(attempt, resp.status, replayable, req.verb, policy):
      break
    inc attempt
    # When the budget does not reach for another try: the last response if there is one.
    let backoff = backoffWithinDeadline(scope.deadline, backoffMs(attempt, resp, policy))
    if backoff < 0:
      if not failed: break
      raiseTotalTimeout(req.settings)
    var closing = 0                  # the client's `close` ends the wait, and the request
    try:
      await scope.sleep(backoff, proc (wake: proc ()) =
        closing = client.closing.armHook(proc () {.gcsafe, raises: [].} =
          {.cast(gcsafe), cast(raises: []).}: wake()))
    finally: client.closing.disarmHook(closing)
  if req.settings.wantsThrow and not resp.ok:
    raiseHttpError(req, resp)     # HttpError carries the buffered body
  # Delivery-rule fallback: deliver a surfaced final body that was buffered (a gate
  # miss, e.g. a retry-budget-exhausted final with throwHttpErrors off) to the sink in
  # one call, then clear it. Mirrors the native engine fallback.
  if not userSink.isNil and resp.body.len > 0 and not resp.bodyTruncated:
    resp = await resp.deliverWhole(userSink)
  return resp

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

proc runRest(ctx: NaviContext): Future[void] {.async.} =
  ## The rest of the chain, or the request.
  if ctx.idx >= ctx.chain.len:
    ctx.req.attach ctx.exchange
    ctx.req.attach ctx.settings
    ctx.res = await runCore(ctx.clientv, ctx.req, ctx.scope, ctx.userSink, ctx.gate)
  else:
    let at = ctx.idx
    let outer = ctx.step
    inc ctx.idx
    ctx.step = Step()
    try: await ctx.chain[at](ctx)
    except:  # noqa: bare - see jserrors
      let e = getCurrentException()
      if e != nil and e of CallEnded: ctx.scope.check()
      raise
    finally:
      ctx.idx = at
      ctx.step = outer

proc next*(ctx: NaviContext): Future[void] {.async.} =
  ## Run the rest of the chain: the next middleware, or -- once they are
  ## exhausted -- the request itself. The outcome lands in `ctx.res`.
  ## A middleware may call it again, to retry for one: the same rest runs once more.
  ## Not before the first call has ended, though: there is one `ctx` for all of them.
  ##
  ## Once `timeouts.total` is up or the call was cancelled it only raises, and the call ends
  ## with that error whatever the middleware does. One that asks yet again is ended.
  let step = ctx.step
  let told = step.told
  # A loop around this may do so without any wait but for promises that are settled, and
  # the runtime fires no timer before the last of those is through.
  if step.asked: await sleep(step.pauseMs)
  step.asked = true
  try:
    if ctx.scope.why == nil: await ctx.runRest()
    elif told:
      step.pauseMs = max(10, min(2 * step.pauseMs, high(int32).int))
      rethrow newError(CallEnded, "navi: the call is over")
    else: ctx.scope.check()
  finally: step.told = ctx.scope.why != nil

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
      fail(SinkStopSignal, "navi: sink requested early stop")

proc wrapSink(s: BodySink, gate: SinkGate): BodySink =
  ## Adapt a caller's void js sink (always continue) into the internal `BodySink`,
  ## marking the gate as fed before each delivery. Nil in -> nil out.
  if s.isNil: return nil
  result = proc(data: seq[byte]): Future[void] {.async.} =
    gate.fed = true
    await s(data)

proc prepare(client: Navi, verb: HttpVerb, target: string, headers: Headers,
             body: sink ResolvedBody, asyncStream: AsyncBodyProducer,
             form, params: seq[(string, string)], scope: Scope): Future[Request] {.async.} =
  ## The request to send. `fetch` cannot reliably stream an upload, so a producer is drained
  ## into memory first.
  let pull = body.stream
  let produced = asyncStream != nil or pull != nil
  body.stream = nil
  if produced: body.typed = true
  # The content goes around `buildRequest`, which would copy it twice (see `withoutBody`).
  var content = ""
  swap(content, body.content)
  var req = buildRequest(client.config, verb, target, headers, body, form, params)
  if body.typed or form.len == 0: swap(req.body, content)      # (else the `form` is sent)
  req.hasStreamedBody = produced
  while produced:
    let chunk = if pull != nil: pull() else: await asyncStream()
    scope.check()
    if chunk.len == 0: break
    req.body.add chunk
  return req

proc perform(client: Navi, verb: HttpVerb, target: string, headers: Headers,
             body: sink ResolvedBody, asyncStream: AsyncBodyProducer,
             form, params: seq[(string, string)], scope: Scope,
             userSink: BodySink, gate: SinkGate): Future[Response] {.async.} =
  ## The work of a `request` within its `scope`.
  let chain = client.config.middleware     # as it is now: draining the producer may take long
  var req = await client.prepare(verb, target, headers, body, asyncStream, form, params,
                                 scope)
  if chain.len == 0:
    return await runCore(client, req, scope, userSink, gate)
  let settings = req.callSettings
  return await runChain(NaviContext(req: move(req), clientv: client, scope: scope,
                                    chain: chain, settings: settings, step: Step(),
                                    userSink: userSink, gate: gate,
                                    exchange: newExchange(nil, not userSink.isNil)))

proc requestResolved(client: Navi, verb: HttpVerb, target: string,
                     headers: Headers, body: sink ResolvedBody,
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
    fail(ValueError,
      "navi: request trailers are not supported on the js backend (fetch cannot send them)")
  let scope = newScope(cancel, client.closing, client.config.totalMs)
  try:
    scope.check()
    result = await scope.run(client.perform(verb, target, headers, body, asyncStream, form,
                                            params, scope, userSink, gate))
  finally:
    scope.done()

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
    fetched: Fetched           ## the response with its body
    scope: Scope               ## the total timeout, cancellation, the client's `close`
    phase: StreamPhase         ## spOpen -> spDrained (body fully read, or failed) or
                               ## spClosed (aborted without draining); see StreamPhase
    failed: ref CatchableError ## the error that ended the body; see `failWith`
  StreamResponse* = ref StreamResponseObj

# No `=destroy` on the js backend: Nim's JavaScript backend does not run Nim
# destructors deterministically (the JS engine's GC owns object lifetime), so a
# backstop would not fire. Call `close` explicitly for a stream you open but will
# not fully read; otherwise the runtime reclaims the response on GC.

proc close*(sr: StreamResponse): Future[void] {.async.} =
  ## Dispose a streaming handle whose body will not be drained: aborts the fetch
  ## body stream so the runtime frees the connection. Idempotent; a no-op once the
  ## body has been drained. Async for parity with the native backends' `close`.
  if sr == nil or sr.phase != spOpen: return    # nil: by a body producer that was asked
  sr.phase = spClosed                           # before `stream` returned
  sr.scope.done()
  sr.fetched.abort()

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

proc openStream(client: Navi, verb: HttpVerb, target: string, headers: Headers,
                body: sink ResolvedBody, asyncStream: AsyncBodyProducer,
                params: seq[(string, string)], scope: Scope): Future[Fetched] {.async.} =
  ## The work of `stream` within its `scope`.
  let req = await client.prepare(verb, target, headers, body, asyncStream, @[], params, scope)
  return await client.exchange(req, scope, req.settings.maxResponseBytes)

proc streamResolved(client: Navi, verb: HttpVerb, target: string, headers: Headers,
                    params: seq[(string, string)], cancel: CancelToken,
                    body: sink ResolvedBody, hasTrailers: bool,
                    asyncStream: AsyncBodyProducer = nil): Future[StreamResponse]
                    {.async.} =
  ## `stream` with its body argument resolved, as `requestResolved` is to `request`.
  checkUnsupported(client.config)
  if hasTrailers:
    fail(ValueError,
      "navi: request trailers are not supported on the js backend (fetch cannot send them)")
  # A stream is one attempt, to the end of its body.
  let scope = newScope(cancel, client.closing,
                       client.config.streamMs)
  try:
    scope.check()
    let fetched = await scope.run(client.openStream(verb, target, headers, body, asyncStream,
                                                    params, scope))
    result = StreamResponse(resp: fetched.head, client: client, fetched: fetched,
                            scope: scope)
    scope.handOver(cancel, client.closing)
  except CatchableError as e:
    scope.done()
    rethrow e

proc stream*[B](client: Navi, verb: HttpVerb, target: string,
                headers = initHeaders(), params: seq[(string, string)] = @[],
                cancel: CancelToken = nil, body: B = "",
                trailers = initHeaders(),
                trailersAtEnd: TrailerProducer = nil): Future[StreamResponse] =
  ## Open a streaming response: fetch and resolve status/headers, returning a
  ## handle whose body streams on demand via `each`/`drain`. Does NOT throw on a
  ## non-2xx status (inspect `status`), and middleware is not applied. Body
  ## decoding is the runtime's here, as for `request`.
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
    sr.scope.done()
    sr.fetched.abort()
  let seen = if sr.scope.why != nil: sr.scope.why else: e      # if that has ended it
  if sr.phase != spClosed: sr.failed = seen
  rethrow seen

proc unreadable(sr: StreamResponse): ref CatchableError =
  ## Why there is nothing more to read.
  if sr.failed != nil: sr.failed
  else: newError(IOError, "navi: stream already drained or closed")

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
    if sr.failed != nil: rethrow sr.failed
    return newSeq[byte](0)
  try:
    let bytes = await sr.fetched.readOne()
    if bytes.len == 0:                      # end of body
      if sr.phase == spOpen: sr.phase = spDrained
      sr.scope.done()
    return bytes
  except CatchableError as e: sr.failWith(e)

proc drain*(sr: StreamResponse, sink: BodySink): Future[void] {.async.} =
  ## Deliver the response body to `sink` as it arrives (size-capped), awaiting it
  ## per chunk so a slow sink paces reads from the stream. Consumes the handle:
  ## call once. On error the body is aborted and the error re-raised. Prefer
  ## the `each` template for the common case.
  if sr.phase != spOpen: rethrow sr.unreadable
  while true:
    let chunk = await sr.readChunk()
    if chunk.len == 0:
      if sr.phase == spClosed: rethrow sr.unreadable      # by the sink
      break
    var delivered = false
    try:
      await sink(chunk)
      delivered = true
    except: sr.failWith(caught("navi: sink failed: "))   # noqa: bare - the caller's code
    finally:
      if not delivered: discard sr.close()               # after a Defect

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
    ## `reconnect` is off. Supports any verb/headers unlike the platform EventSource.
    client: Navi
    req: Request
    reconnect: bool
    baseRetryMs: int
    retryMs: int
    minRetryMs: int           ## floor under every delay (a retry: 0 cannot spin us)
    maxRetryMs: int
    sawEvent: bool            ## the current connection delivered at least one event
    conn: Fetched             ## the response of the current connection, or nil
    connScope: Scope          ## its part of `scope`, which ends after `idleTimeoutMs`
    parser: SseParser
    closed: bool
    waiting: bool             ## a `next` is under way
    failed: ref CatchableError  ## what ended the stream, if it was an error
    scope: Scope              ## the stream: cancellation, the client's `close`, its own
    idleTimeoutMs: int        ## bound on a single read / (re)open wait; 0 = unbounded
  SseStream* = ref SseStreamObj

proc release(s: SseStream) =
  ## Let go of the current connection, if there is one.
  if s.connScope != nil: s.connScope.done()
  if s.conn != nil: s.conn.abort()
  s.conn = nil

proc close*(s: SseStream)

proc openConn(s: SseStream, again = false): Future[void] {.async.} =
  ## Open the fetch stream, `again` after a drop, and require a 200 text/event-stream
  ## response. A 204 to a reconnect closes `s`.
  checkUnsupported(s.client.config)
  s.parser.reset()
  var req = s.req
  let lid = s.parser.lastEventId()
  if lid.len > 0: req.headers["last-event-id"] = lid
  s.connScope = s.scope.within()     # no total timeout: long-lived
  s.connScope.startTimer(s.idleTimeoutMs, "SSE connect")
  try:
    s.conn = await s.client.exchange(req, s.connScope, cap = 0)
    s.connScope.stopTimer()
    let head = s.conn.head
    if again and head.status == 204:       # how a server says not to come back
      s.close()
      return
    if head.status != 200:
      fail(IOError, "navi: SSE got status " & $head.status & " (expected 200)")
    let ct = head.headers.get("content-type")
    if not ct.toLowerAscii.startsWith("text/event-stream"):
      fail(IOError,
        "navi: SSE expected Content-Type text/event-stream, got '" & ct & "'")
  except CatchableError as e:
    s.release()
    rethrow e

proc sse*(client: Navi, target: string, verb = GET,
          headers = initHeaders(), body = "",
          params: seq[(string, string)] = @[],
          lastEventId = "", reconnect = true,
          retryMs = 3000, maxRetryMs = 30_000,
          minRetryMs = defaultSseMinRetryMs, idleTimeoutMs = 45_000,
          cancel: CancelToken = nil): Future[SseStream] {.async.} =
  ## Open a Server-Sent Events stream over fetch. The initial response is validated
  ## up front (a non-200 or non `text/event-stream` response raises). Consume with
  ## `next` (none at end) or `each` (a real loop, so break/return work). Reconnects
  ## transparently on a drop, resending Last-Event-ID and honoring the server's
  ## retry: (backoff to `maxRetryMs`), unless `reconnect` is false. Decoding is
  ## the runtime's, as elsewhere on js.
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
  ##
  ## `idleTimeoutMs` bounds how long a single read or (re)open may wait before the stream
  ## reconnects, or raises with `reconnect` off. Any byte counts, a keep-alive comment
  ## included. 0 disables it. `timeouts.total` and `timeouts.attempt` do not apply, and
  ## closing the client ends the stream.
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
    parser: initSseParser(lastEventId), idleTimeoutMs: idleTimeoutMs,
    scope: newScope(cancel, client.closing))
  try: await s.openConn()
  except CatchableError as e:
    s.scope.done()
    rethrow e
  s.scope.handOver(cancel, client.closing)
  return s

proc close*(s: SseStream) =
  ## Stop consuming and abort the body so the runtime frees the connection. A `next` that
  ## is waiting ends with none. Idempotent. Not awaitable (abort is synchronous).
  if s.closed: return
  s.closed = true
  s.release()
  s.scope.giveUp(newError(IOError, "navi: SSE stream closed"))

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
  s.release()
  if s.sawEvent: s.retryMs = s.baseRetryMs
  else: s.retryMs = sseBackoff(s.retryMs, s.baseRetryMs, s.minRetryMs, s.maxRetryMs)
  s.sawEvent = false

proc giveUp(s: SseStream, e: ref CatchableError) =
  ## The stream is over with an error, which every later `next` raises as well: "none"
  ## would tell of a stream that ended.
  s.failed = e
  s.close()

proc over(s: SseStream): bool =
  ## Whether the stream, or its client, has been closed.
  s.closed or (s.scope.why != nil and s.scope.why of ClientClosedError)

proc parsed(s: SseStream): Option[SseEvent] =
  ## The next event of what has arrived.
  result = s.parser.next()
  if result.isSome:
    if s.parser.retryMs() >= 0:
      s.baseRetryMs = sseRetryDelay(s.parser.retryMs(), s.minRetryMs, s.maxRetryMs)
    s.sawEvent = true                  # this connect earned a base-delay reset

proc arrival(s: SseStream): Future[Option[SseEvent]] {.async.} =
  ## Read until an event is complete, or the stream has ended.
  while not s.over:
    let ev = s.parsed()
    if ev.isSome: return ev
    if s.conn == nil:
      if not s.reconnect: break
      try:
        await s.scope.sleep(sseRetryDelay(s.retryMs, s.minRetryMs, s.maxRetryMs))
        await s.openConn(again = true)
        if s.over: break
      except CatchableError as e:
        if s.scope.why != nil:
          if s.over: break
          s.giveUp(e)
          rethrow e
        s.retryMs = sseBackoff(s.retryMs, s.baseRetryMs, s.minRetryMs, s.maxRetryMs)
        continue
    var chunk: seq[byte]
    try:
      s.connScope.startTimer(s.idleTimeoutMs, "SSE read")
      chunk = await s.conn.readOne()
      s.connScope.stopTimer()
    except CatchableError as e:
      if s.over: break
      if not s.reconnect or s.scope.why != nil:
        s.giveUp(e)
        rethrow e
    if chunk.len == 0:                 # the end of the body, or a drop
      s.dropConn()
      continue
    try:
      s.parser.feed(asString(chunk))
    except CatchableError as e:
      # A maxSseEventBytes breach leaves a parse state that is of no use, so it ends the
      # stream, and with it the runtime's connection.
      s.giveUp(e)
      rethrow e
  return none(SseEvent)

proc next*(s: SseStream): Future[Option[SseEvent]] {.async.} =
  ## The next event, or none once the stream ends. Reconnects transparently on a
  ## drop when enabled, resending Last-Event-ID.
  ##
  ## An error ends the stream, and every later `next` raises it again: a drop or an
  ## expired `idleTimeoutMs` with `reconnect` off, an event over `maxSseEventBytes`, and
  ## `RequestCancelledError` once the stream's `cancel` token is tripped. Call it again only
  ## when it has returned: a `next` while another one is waiting raises `ValueError`.
  if s.failed != nil: rethrow s.failed
  if s.waiting: fail(ValueError, "navi: another next() of this event stream is waiting")
  s.waiting = true
  try:
    yieldSlice()                       # one read can bring thousands of events
    result = await s.arrival()
  finally: s.waiting = false

template each*(s: SseStream; ev, body: untyped): untyped =
  ## Consume events until the stream ends, binding `ev` to each `SseEvent`. A real
  ## loop (over the awaited `next`), so break/continue/return work.
  let stream = s                    # not evaluated anew for each event
  while true:
    let evOpt = await stream.next()
    if evOpt.isNone: break
    let ev = evOpt.get
    body

proc websocket*(client: Navi, url: string,
                headers = initHeaders(),
                maxMessageBytes = 0, keepAlive = 0): Future[WebSocket] {.async.} =
  ## Open a WebSocket over the runtime's native `WebSocket`. Accepts `ws://` /
  ## `wss://` (or http/https, which are mapped to ws/wss). Use `send`, `receive`,
  ## and `close`. `headers` is ignored, and so are `config.headers`, `config.auth` and the
  ## client's cookie jar: a browser WebSocket cannot set handshake headers. What goes out
  ## with the handshake, cookies included, is the runtime's to decide, and so is ping/pong.
  ##
  ## `maxMessageBytes` (0 = unlimited) rejects an oversized message on delivery, for parity
  ## with the native backends (closing without a code: the runtime does not let a script
  ## send 1009). The runtime has already buffered it and enforces its own limit, so this is
  ## not a memory guard.
  ## `keepAlive` is accepted for API parity but ignored: the runtime manages its own
  ## WebSocket keepalive and does not expose ping/pong.
  ##
  ## Any other scheme, or no host (`wss:///path`), raises `UrlError`, matching the native
  ## clients rather than leaving the runtime to reject it (#435, #507).
  ## `timeouts.total` and `timeouts.attempt` bound the opening, whichever is shorter.
  discard keepAlive
  checkUnsupported(client.config)
  let scope = newScope(nil, client.closing, client.config.streamMs)
  try:
    # http(s) for ws(s), as the native clients dial it
    let target = parseWsUrl($join(client.config.prefixUrl, url), relativeOk = true)
    checkHandshake(target, headers)
    let u = runtimeUrl(target)
    result = await openWebSocket("ws" & ($u)["http".len .. ^1], maxMessageBytes, scope)
  finally: scope.done()

include navi/private/stream_verbs
include navi/private/verbs
