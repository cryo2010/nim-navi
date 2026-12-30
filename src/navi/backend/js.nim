## JavaScript transport: HTTP via the runtime's `fetch`.
##
## `fetch` already performs TLS, HTTP-version negotiation, redirect following,
## and content-decoding, so navi does none of that here. This module marshals a
## navi `Request` into a `fetch` call and the `Response` back, surfacing
## Set-Cookie via getSetCookie() so the entry's opt-in cookie jar can read it.
## JavaScript-only: compiled solely through `import navi/js` under `nim js`.

when not defined(js):
  {.error: "navi/backend/js is JavaScript-only; compile with `nim js` via `import navi/js`.".}

import std/[asyncjs, jsffi]
from std/strutils import cmpIgnoreCase
import ../core/[headers, url, request, response, cancel, sinkgate]
import ./jserrors

type
  BodySink* = proc(data: seq[byte]): Future[void] {.closure.}
    ## Streaming download sink for the js backend. Awaitable: `drainToSink` `await`s
    ## it per chunk read from the fetch `ReadableStream`, so a slow sink naturally
    ## paces reads from the stream rather than buffering the whole body. Takes an
    ## owned `seq[byte]` (the chunk crosses an `await`).
    ##
    ## Deliberately `seq[byte]`, unlike the native backends' `string` sink: the chunk
    ## originates as a JS `Uint8Array` (bulk-copied into Nim, so there is no owned
    ## Nim buffer to move regardless of type), and `seq[byte]` is the
    ## binary-clean representation here -- the buffered `.text()` path goes through a
    ## JS (UTF-16) string and a UTF-8 transcode, so routing bytes through it would
    ## risk the same lossiness. Portable sinks targeting both js and native must
    ## handle both element types.

  GatedBodySink* = proc(data: seq[byte]): Future[bool] {.closure.}
    ## A response sink for `request()` that can stop the download early. Like
    ## `BodySink` it receives decoded body chunks of the FINAL surfaced response
    ## (`seq[byte]`, from a JS Uint8Array) and is awaited (backpressure), but returns
    ## `Future[bool]`: `true` keeps the transfer going, `false` stops it cleanly (the
    ## request returns normally with `res.body == ""` and `res.bodyTruncated == true`,
    ## the fetch body aborted). Only the final response's body is delivered;
    ## redirect/retry/thrown-error bodies never reach it.

  AsyncBodyProducer* = proc(): Future[string] {.closure.}
    ## Pull-based upload source for the js backend, accepted by `body` for API parity
    ## with the native async backends. `fetch` cannot stream a request body, so it is
    ## drained (awaited chunk by chunk) into a buffered body before sending, exactly
    ## like the sync `BodyProducer` on js. Its `Future` is `std/asyncjs`'s. Returns
    ## the next chunk, or "" at end of body.

# --- fetch / DOM bindings ---
proc fetch(url: cstring, init: JsObject): Future[JsObject] {.importjs: "fetch(#, #)".}
proc checkUrl(url: cstring) {.importjs: "new URL(#)".}
proc newHeaders(): JsObject {.importjs: "new Headers()".}
proc append(h: JsObject, name, value: cstring) {.importjs: "#.append(#, #)".}
proc fromLatin1(s: JsObject): string {.importjs: "Array.from(#, (c) => c.charCodeAt(0))".}
proc toLatin1(s: string): cstring {.importjs:
  "Array.from(#, (b) => String.fromCharCode(b)).join('')".}
  ## A header value: the runtime has one UTF-16 unit for each byte of it, up to U+00FF,
  ## where `$` and `cstring` would convert from and to UTF-8.
proc headerEntries(res: JsObject): JsObject {.importjs: "Array.from(#.headers.entries())".}
proc setCookieList(res: JsObject): JsObject {.importjs: "(#.headers.getSetCookie?.() ?? [])".}
proc jsLen(arr: JsObject): int {.importjs: "#.length".}
proc bodyToU8(s: string): JsObject {.importjs: "new Uint8Array(#)".}
  ## A `Uint8Array` of a Nim js `string`'s bytes, byte-exact, in one copy. A Nim js
  ## `string` is a plain JS array of byte values, so `new Uint8Array` on it already
  ## IS its bytes. Request bodies go to `fetch` this way rather than as a `cstring`:
  ## the `cstring` conversion decodes the bytes as UTF-8 into a JS (UTF-16) string
  ## and `fetch` re-encodes them, which is only the identity for a body that is
  ## already valid UTF-8 -- any other byte >= 0x80 went on the wire as U+FFFD (#417).
proc joinBytes(chunks: JsObject): seq[byte] {.importjs: """((chunks) => {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const all = new Array(Math.min(total, 1 << 25));
  let at = 0;
  for (const c of chunks) for (let i = 0, n = c.length; i < n; i++) all[at++] = c[i];
  return all;
})(#)""".}
  ## The bytes of the `Uint8Array`s in one Nim `seq[byte]`, which is a plain JS array of
  ## byte values, as a `string` is. A loop inside the runtime, not one in Nim: a jsffi
  ## property read plus a `.to(int)` conversion per byte blocked the event loop (#412),
  ## and `Array.prototype.slice` takes five times as long from 1 MB on. V8 makes a much
  ## larger array than 1 << 25 a hash table, so that it only grows into the rest.
proc asString*(bytes: seq[byte]): string {.importjs: "(#)".}
  ## The same array under its other type.
proc jsArray(item: JsObject): JsObject {.importjs: "[#]".}
proc jsArray(): JsObject {.importjs: "Array(@)".}
proc push(arr, item: JsObject) {.importjs: "#.push(#)".}

proc bytesOfBody*(s: string): seq[byte] {.importjs: "Array.prototype.slice.call(#)".}
  ## Bulk-copy a Nim js `string` to `seq[byte]` in one call: on the js backend both
  ## are plain JS arrays of byte values, so this is a native array copy rather than
  ## a per-char loop. For the buffered-body fallback that hands a buffered body to
  ## a `seq[byte]` sink.
proc bodyReader*(res: JsObject): JsObject {.importjs: """((res, done) =>
  res.body ? res.body.getReader() : {read: async () => {
    if (done) return {done};
    done = true;
    return {done: false, value: new Uint8Array(await res.arrayBuffer())};
  }})(#, false)""".}
  ## A 204, 205 or 304 response, and one to a HEAD, has `null` for a body, and so has every
  ## response on a runtime that does not stream them.
proc setTimeout(cb: proc (), ms: int) {.importjs: "setTimeout(#, #)".}
proc abortAfter(ms: int): JsObject {.importjs: "AbortSignal.timeout(#)".}
proc newAbortController(): JsObject {.importjs: "new AbortController()".}
proc abort(c: JsObject) {.importjs: "#.abort()".}
proc signalOf(c: JsObject): JsObject {.importjs: "#.signal".}
proc anySignal(a, b: JsObject): JsObject {.importjs: "AbortSignal.any([#, #])".}

proc readChunkJs(reader: JsObject): Future[JsObject] {.importjs: "#.read()".}

proc readChunk(reader: JsObject): Future[JsObject] {.async.} =
  ## `reader.read()`, with a native JS rejection (undici's TypeError("terminated")
  ## when the connection drops mid-body, an AbortError) turned into a Nim `IOError`
  ## carrying its cause, so `except CatchableError` handlers (the SSE reconnect loop,
  ## `drain`, the retry loop) see it instead of a foreign error escaping them all.
  try:
    result = await readChunkJs(reader)
  except:  # noqa: bare - a body-read rejection is a native JS error (no Nim m_type)
    rethrow caught("navi: body read failed: ")

proc fetchTarget(req: Request): cstring =
  ## The URL for `fetch`, which would say no more of a bad one than "fetch failed".
  result = cstring(req.url.absoluteTarget)
  let target = result
  refuse("invalid URL '" & $target & "'"): checkUrl(target)

proc buildInit(req: Request, signal: JsObject, hasSignal: bool): JsObject =
  result = newJsObject()
  result["method"] = cstring($req.verb)
  let h = newHeaders()
  for (name, value) in req.headers.pairs:
    # Meant for a proxy, which `fetch` hides: the origin would receive it (#483).
    if cmpIgnoreCase(name, "proxy-authorization") == 0: continue
    refuse("invalid header '" & name & "'"): append(h, cstring(name), toLatin1(value))
  result["headers"] = h
  if req.body.len > 0:
    result["body"] = bodyToU8(req.body)   # raw bytes, not a transcoded cstring
  result["redirect"] = cstring("follow")      # the browser follows redirects
  result["credentials"] = cstring("include")  # and owns the cookie jar
  if hasSignal:
    result["signal"] = signal   # aborts on timeout and/or the caller's cancel

proc readHeaders(res: JsObject): Headers =
  result = initHeaders()
  let entries = headerEntries(res)
  for i in 0 ..< jsLen(entries):
    let pair = entries[i]
    let name = $pair[0].to(cstring)
    # `entries()` folds duplicate headers into one comma-joined value, which is
    # lossy for Set-Cookie (an Expires date contains a comma). Skip it here and
    # re-add each cookie individually from getSetCookie() below. In a browser
    # getSetCookie() returns [] (Set-Cookie is hidden), so this is a no-op there.
    if cmpIgnoreCase(name, "set-cookie") == 0: continue
    result.add(name, fromLatin1(pair[1]))
  let cookies = setCookieList(res)
  for i in 0 ..< jsLen(cookies):
    result.add("set-cookie", fromLatin1(cookies[i]))

proc toResponse(res: JsObject, body: string): Response =
  initResponse(res["status"].to(int), $res["statusText"].to(cstring),
               "",                    # fetch does not expose the negotiated version
               readHeaders(res), body)

proc tooLarge() {.noreturn.} =
  fail(ResponseTooLargeError, "navi: response exceeded maxResponseBytes")

proc announcedBytes(res: JsObject): float {.importjs: """((res) =>
  res.body && !res.headers.get('content-encoding')
    ? Number(res.headers.get('content-length')) || 0 : 0)(#)""".}
  ## The size of the body if its head tells: not for a compressed one, which arrives here
  ## decoded. A `float`, since an `int` has 32 bits.
proc cancelReader(reader: JsObject) {.importjs: "#.cancel?.().catch(() => {})".}

proc eachChunk(res: JsObject, cap: int,
               take: proc(chunk: JsObject): Future[void]): Future[void] {.async.} =
  ## Hand the chunks of the body to `take`, awaiting it so that it paces the reads
  ## (backpressure). More than `cap` bytes (when > 0), counted after decoding, raise
  ## `ResponseTooLargeError`, at once if the head announces them. An error frees the
  ## connection.
  let reader = bodyReader(res)
  try:
    if cap > 0 and announcedBytes(res) > cap.float: tooLarge()
    var seen = 0.0
    while true:
      let chunk = await readChunk(reader)
      if chunk["done"].to(bool): break
      if jsLen(chunk["value"]) == 0: continue
      seen += jsLen(chunk["value"]).float
      if cap > 0 and seen > cap.float: tooLarge()
      await take(chunk["value"])
  except:  # noqa: bare - whatever it was, `caught` returns or passes it on
    cancelReader(reader)
    rethrow caught("navi: sink failed: ")

proc readBody(res: JsObject, cap: int): Future[string] {.async.} =
  ## The whole body, byte for byte: `res.text()` would decode it as UTF-8, which loses
  ## every byte that is not.
  let chunks = jsArray()
  await eachChunk(res, cap, proc(chunk: JsObject): Future[void] {.async.} =
    chunks.push(chunk))
  return joinBytes(chunks).asString

proc drainToSink*(res: JsObject, sink: BodySink, cap: int): Future[void] =
  ## Stream the response body to `sink`; see `eachChunk`.
  eachChunk(res, cap, proc(chunk: JsObject): Future[void] = sink(joinBytes(jsArray(chunk))))

proc readOne*(reader: JsObject): Future[seq[byte]] {.async.} =
  ## Read one non-empty chunk from a fetch body reader as bytes, or @[] at end of
  ## body. The pull equivalent of `drainToSink`; the caller holds the reader across
  ## calls and applies the size cap.
  while true:
    let chunk = await readChunk(reader)
    if chunk["done"].to(bool): return newSeq[byte](0)
    let arr = chunk["value"]
    if jsLen(arr) == 0: continue            # empty chunk mid-stream: read more
    return joinBytes(jsArray(arr))

proc fetchExchange*(req: Request, sink: BodySink, timeout = 0,
                    cancel: CancelToken = nil, cap = 0,
                    userSink: BodySink = nil, gate: SinkGate = nil): Future[Response] {.async.} =
  ## One request/response through `fetch`. With a `sink`, the body streams to it
  ## and `Response.body` is left empty; otherwise the body is buffered. A nonzero
  ## `timeout` aborts the fetch after that many ms; `cancel` aborts it on demand.
  ## `cap` (when > 0) caps the body size.
  ##
  ## `userSink`/`gate` (when set) are the buffered `request()` gated-sink path: after
  ## the headers arrive the gate decides whether this response is surfaced; if so the
  ## body streams to `userSink` (a wrapped sink that raises `SinkStopSignal` on an
  ## early stop, which aborts the fetch body and returns a truncated response); if not
  ## the body is buffered for the policy layer. To make the early-stop abort possible
  ## an AbortController is always created when `userSink` is set (folded into the
  ## signal combination), even without a cancel token or timeout.
  var controller: JsObject
  let wantCancel = cancel != nil
  var hook = 0
  let wantGated = not userSink.isNil and not gate.isNil
  if wantCancel or wantGated:
    controller = newAbortController()
    if wantCancel:
      hook = cancel.armHook(proc() {.gcsafe, raises: [].} = controller.abort())
  let target = fetchTarget(req)
  var signal: JsObject
  let haveController = wantCancel or wantGated
  if haveController and timeout > 0: signal = anySignal(signalOf(controller), abortAfter(timeout))
  elif haveController:               signal = signalOf(controller)
  elif timeout > 0:                  signal = abortAfter(timeout)
  let init = buildInit(req, signal, haveController or timeout > 0)
  var res: JsObject
  try:
    res = await fetch(target, init)
  except:  # noqa: bare - a fetch rejection is a native JS error (no Nim m_type),
           # so a typed `except` would re-raise it. Surface it as a Nim exception
           # the retry loop and user `try/except` can handle like any transport error.
    if wantCancel and cancel.cancelled:
      fail(RequestCancelledError, "navi: request cancelled")
    rethrow caught("navi: fetch failed: ", sending = true)
  finally:
    cancel.disarmHook(hook)
  if wantGated:
    # js `fetch` hides the negotiated version, so httpVersion is "" (protocolAllowed
    # passes on js, http == {}); the redirect/digest mirrors are inert (fetch follows
    # redirects itself, js has no digest), so the gate reduces to the retry/throw
    # decisions the js retry mirror fills.
    let snap = toResponse(res, "")
    if gate.wantsDelivery("", snap.status, snap.headers):
      try:
        await drainToSink(res, userSink, cap)
      except SinkStopSignal:
        abort(controller)              # stop the body stream; the request still returns
        var r = toResponse(res, "")
        r.bodyTruncated = true
        return r
      return toResponse(res, "")
    # Not surfaced: buffer for the policy layer (the runCore fallback delivers a
    # surfaced final body via the same userSink).
    result = toResponse(res, await readBody(res, cap))
  elif sink.isNil:
    result = toResponse(res, await readBody(res, cap))
  else:
    await drainToSink(res, sink, cap)
    result = toResponse(res, "")

proc fetchOpen*(req: Request, timeout = 0,
                cancel: CancelToken = nil): Future[(JsObject, JsObject)] {.async.} =
  ## Fetch and resolve the response (status + headers), leaving the body unread for
  ## the pull-based streaming handle. Returns `(response, abortController)`; the
  ## controller aborts the still-open body stream when the caller closes the handle
  ## without draining it. Redirects and decoding are the runtime's, as in
  ## `fetchExchange`. A nonzero `timeout` aborts the fetch after that many ms, and
  ## `cancel` aborts it on demand.
  let controller = newAbortController()
  let signal = if timeout > 0: anySignal(signalOf(controller), abortAfter(timeout))
               else: signalOf(controller)
  let target = fetchTarget(req)
  let init = buildInit(req, signal, true)
  let hook = cancel.armHook(proc() {.gcsafe, raises: [].} = controller.abort())
  var res: JsObject
  try:
    res = await fetch(target, init)
  except:  # noqa: bare - a fetch rejection is a native JS error (see fetchExchange).
    throwIfCancelled(cancel)
    rethrow caught("navi: fetch failed: ", sending = true)
  finally:
    cancel.disarmHook(hook)
  result = (res, controller)

proc headerSnapshot*(res: JsObject): Response = toResponse(res, "")
  ## The status/headers of a fetch response, with an empty body: the snapshot a
  ## streaming handle exposes before its body is drained.

proc abortBody*(controller: JsObject) = controller.abort()
  ## Abort a fetch whose body stream is still open, so the runtime frees the
  ## connection. Used when a streaming handle is closed without being drained.

proc sleep*(ms: int): Future[void] =
  ## Retry backoff, resolved by the runtime's timer.
  newPromise(proc (resolve: proc ()) = setTimeout(resolve, ms))
