## JavaScript transport: HTTP via the runtime's `fetch`.
##
## `fetch` already performs TLS, HTTP-version negotiation and content-decoding, so navi
## does none of that here. This module marshals a
## navi `Request` into a `fetch` call and the `Response` back, surfacing
## Set-Cookie via getSetCookie() so the entry's cookie jar can read it.
## JavaScript-only: compiled solely through `import navi/js` under `nim js`.

when not defined(js):
  {.error: "navi/backend/js is JavaScript-only; compile with `nim js` via `import navi/js`.".}

import std/[asyncjs, jsffi]
from std/strutils import cmpIgnoreCase, split
import ../core/[headers, url, request, response, sinkgate, codings]
import ./[jserrors, jsscope]
export jsscope.sleep

type
  BodySink* = proc(data: seq[byte]): Future[void] {.closure.}
    ## Streaming download sink for the js backend. Awaitable: `receive` `await`s
    ## it per chunk read from the fetch `ReadableStream`, so a slow sink naturally
    ## paces reads from the stream rather than buffering the whole body. Takes an
    ## owned `seq[byte]` (the chunk crosses an `await`).
    ##
    ## Deliberately `seq[byte]`, unlike the native backends' `string` sink: the chunk
    ## originates as a JS `Uint8Array` (bulk-copied into Nim, so there is no owned
    ## Nim buffer to move regardless of type). Portable sinks targeting both js and
    ## native must handle both element types.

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
proc hasBaseUrl(): bool {.importjs: "(typeof location !== 'undefined')".}
proc jsUrl(url, base: cstring): cstring {.importjs: """((url, base) => {
  const u = new URL(url, base || globalThis.location?.href);
  u.username = u.password = u.hash = '';
  return u.href;
})(#, #)""".}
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
proc bodyToU8(s: string): JsObject {.importjs: """((s) => {
  const bytes = new Uint8Array(s.length);
  bytes.set(s);
  return bytes;
})(#)""".}
  ## A `Uint8Array` of a Nim js `string`'s bytes, byte-exact, in one copy: a Nim js
  ## `string` is a plain JS array of byte values. (`new Uint8Array(s)` lists them once more
  ## on the way in Node 22, at eight bytes for each.)
  ##
  ## Request bodies go to `fetch` this way rather than as a `cstring`:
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
proc asBytes*(s: string): seq[byte] {.importjs: "(#)".}
  ## And back.
proc uploadOf*(body: string): JsObject =
  ## A request body as `fetch` takes it, or nil if there is none.
  if body.len > 0: result = bodyToU8(body)

proc withoutBody*(req: Request): Request =
  ## `req` with an empty body. A Nim `string` takes eight bytes for each byte on js, and
  ## each assignment of a `Request` copies it, so navi passes the body on as an `uploadOf`.
  for name, copy, field in fieldPairs(result, req):
    when name != "body": copy = field

proc jsArray(item: JsObject): JsObject {.importjs: "[#]".}
proc jsArray(): JsObject {.importjs: "Array(@)".}
proc push(arr, item: JsObject) {.importjs: "#.push(#)".}

proc bodyReader(res: JsObject): JsObject {.importjs: """((res, done) =>
  res.body ? res.body.getReader() : {read: async () => {
    if (done) return {done};
    done = true;
    return {done: false, value: new Uint8Array(await res.arrayBuffer())};
  }})(#, false)""".}
  ## A 204, 205 or 304 response, and one to a HEAD, has `null` for a body, and so has every
  ## response on a runtime that does not stream them.
proc newAbortController(): JsObject {.importjs: "new AbortController()".}
proc abort(c: JsObject) {.importjs: "#.abort()".}
proc signalOf(c: JsObject): JsObject {.importjs: "#.signal".}
proc read(reader: JsObject): Future[JsObject] {.importjs: "#.read()".}

proc asRuntime(url, base: string): Url =
  try:
    result = parseUrl($jsUrl(cstring(url), cstring(base)))
    result.requireHttp()
  except UrlError as e: rethrow e
  except:  # noqa: bare - `new URL` throws a TypeError
    fail(UrlError, "navi: invalid URL '" & url & "': " & getCurrentExceptionMsg())

proc runtimeUrl*(url: Url): Url =
  ## `url` as the runtime reads it, without userinfo and fragment. `fetch` parses by the
  ## WHATWG rules, which differ from those of `std/uri`: of `http://evil.test\.good.test/`
  ## they take the host `evil.test`, and they undo escapes, tabs and other ways to write a
  ## host. What navi decides by the origin, first of all which cookies and credentials to
  ## send, has to be decided on this one, and it is the one to give to `fetch`.
  ##
  ## A target without a scheme is resolved by the runtime where that has something to
  ## resolve it against, such as a page; elsewhere it raises `UrlError`, as does every URL
  ## that the native clients refuse.
  url.requireHttp(relativeOk = hasBaseUrl())
  if hasCtlChars(url.requestTarget):               # `new URL` would drop them
    fail(UrlError, "navi: invalid request target (path or query contains CR, LF, or NUL)")
  asRuntime(if url.scheme.len == 0: $url else: url.absoluteTarget, "")

proc runtimeUrl*(location: string, base: Url): Url = asRuntime(location, base.absoluteTarget)
  ## The target of a redirect from `base`, which is a `runtimeUrl` itself.

proc buildInit(req: Request, upload, signal: JsObject, follow: bool,
               credentials: cstring): JsObject =
  result = newJsObject()
  if not upload.isNil and req.verb in {GET, HEAD}:
    fail(ValueError, "navi: fetch cannot send a " & $req.verb & " with a body")
  result["method"] = cstring($req.verb)
  let h = newHeaders()
  for (name, value) in req.headers.pairs:
    # Meant for a proxy, which `fetch` hides: the origin would receive it (#483).
    if cmpIgnoreCase(name, "proxy-authorization") == 0: continue
    # The runtime sets it, to the size of the body. Node takes one of the caller's as well,
    # and then waits for ever, or fails, if it is another size (#608).
    if cmpIgnoreCase(name, "content-length") == 0: continue
    refuse("invalid header '" & name & "'"): append(h, cstring(name), toLatin1(value))
  result["headers"] = h
  if not upload.isNil: result["body"] = upload
  result["redirect"] = if follow: cstring("follow") else: cstring("manual")
  result["credentials"] = credentials
  result["signal"] = signal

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

type Fetched* = ref object
  ## A response of `fetch` whose body has not been read yet. `abort` it if it will not be.
  res: JsObject
  scope: Scope                ## what it is part of; its end aborts it
  hook: int
  controller: JsObject        ## its AbortController
  verb: HttpVerb
  cap: int                    ## bytes the body may have after decoding; 0 = no limit
  seen: float                 ## bytes so far; an `int` has 32 bits
  reader: JsObject            ## the reader of its body, from the first `pull` on

proc finish(f: Fetched) = f.scope.forget(f.hook)

proc abort*(f: Fetched) =
  ## Drop what is left of the response, so that the runtime frees the connection.
  f.finish()
  f.controller.abort()

proc open*(req: Request, upload: JsObject, scope: Scope, follow: bool, credentials: cstring,
           cap: int): Future[Fetched] {.async.} =
  ## Send `req`, whose URL is a `runtimeUrl`, with the body `upload` (see `uploadOf`; that
  ## of `req` is not looked at). `credentials` is that of `fetch`.
  ##
  ## Resolved with the response once its head has
  ## arrived. The runtime decodes the body, and with `follow` it follows redirects. Reading
  ## more than `cap` bytes of the body (0 = no limit) raises `ResponseTooLargeError`.
  let controller = newAbortController()
  let init = buildInit(req, upload, signalOf(controller), follow, credentials)
  let f = Fetched(scope: scope, controller: controller, verb: req.verb, cap: cap)
  # At once if the scope has ended: `fetch` then sends nothing.
  f.hook = scope.onEnd(proc () {.gcsafe, raises: [].} = controller.abort())
  try: f.res = await fetch(cstring(req.url.absoluteTarget), init)
  except:  # noqa: bare - a fetch rejection is a native JS error (no Nim m_type)
    let e = caught("navi: fetch failed: ", sending = true)
    f.finish()
    scope.check()              # its end, if that is why
    rethrow e
  return f

proc decodesZstd(): bool {.importjs: """(() => {
  const [major, minor] = (globalThis.process?.versions?.undici ?? '99.0').split('.').map(Number);
  return major > 7 || major === 7 && minor >= 11;
})(@)""".}
  ## Node decodes it from some version on, whether it asked for it or not. Nothing but the
  ## version tells before the body is there. Others that do not know it do not ask for it.

proc isDecoded(f: Fetched, headers: Headers): bool =
  ## Whether the runtime undoes the Content-Encoding, which it leaves in the headers. It
  ## knows the same codings as the native clients, or none of a list that has another. For
  ## it, "identity" in a list is another.
  let codings =
    try: codingsToUndo(headers.contentEncoding)
    except ValueError: return false
  codings.len > 0 and codings.len == headers.contentEncoding.split(',').len and
    ("zstd" notin codings or decodesZstd())

proc head*(f: Fetched): Response =
  ## The status and the headers, with an empty body. The headers are those of the decoded
  ## body, as on the native clients.
  result = initResponse(f.res["status"].to(int), $f.res["statusText"].to(cstring),
                        "",           # fetch does not expose the negotiated version
                        readHeaders(f.res), "")
  if f.isDecoded(result.headers):
    result.headers.markStreamed(result.status, f.verb)

proc redirected*(f: Fetched): bool = f.res["redirected"].to(bool)
  ## Whether `fetch` has followed a redirect to get this response.

proc tooLarge() {.noreturn.} =
  fail(ResponseTooLargeError, "navi: response exceeded maxResponseBytes")

proc announcedBytes(res: JsObject): float {.importjs: """((res) =>
  res.body && !res.headers.get('content-encoding')
    ? Number(res.headers.get('content-length')) || 0 : 0)(#)""".}
  ## The size of the body if its head tells: not for a compressed one, which arrives here
  ## decoded. A `float`, since an `int` has 32 bits.

proc url*(f: Fetched): Url = parseUrl($f.res["url"].to(cstring))
  ## Where the response came from.

proc pull(f: Fetched): Future[JsObject] {.async.} =
  ## The next chunk of the body, a `Uint8Array` that is not empty, or nil at its end. The
  ## cap counts after decoding, and raises before the first read if the head announces more.
  var chunk: JsObject
  while true:
    yieldSlice()
    try:
      if f.reader.isNil:
        if f.cap > 0 and announcedBytes(f.res) > f.cap.float: tooLarge()
        f.reader = bodyReader(f.res)
      chunk = await f.reader.read()
    except:  # noqa: bare - a body-read rejection is a native JS error (no Nim m_type),
             # e.g. undici's TypeError("terminated") when the connection drops
      let e = caught("navi: body read failed: ")
      f.scope.check()
      rethrow e
    f.scope.check()
    if chunk["done"].to(bool):
      f.finish()
      return default(JsObject)
    f.seen += jsLen(chunk["value"]).float
    if f.cap > 0 and f.seen > f.cap.float: tooLarge()
    if jsLen(chunk["value"]) > 0: return chunk["value"]

proc readOne*(f: Fetched): Future[seq[byte]] {.async.} =
  ## The next non-empty chunk of the body as bytes, or @[] at its end.
  let chunk = await f.pull()
  if chunk.isNil: return newSeq[byte](0)
  return joinBytes(jsArray(chunk))

proc eachChunk(f: Fetched,
               take: proc (chunk: JsObject): Future[void]): Future[void] {.async.} =
  ## Hand the chunks of the body to `take`, awaiting it so that it paces the reads
  ## (backpressure). An error frees the connection.
  var whole = false
  try:
    while true:
      let chunk = await f.pull()
      if chunk.isNil: break
      await take(chunk)
    whole = true
  except: rethrow caught("navi: sink failed: ")   # noqa: bare - the sink is the caller's code
  finally:
    if not whole: f.abort()

proc receive*(f: Fetched, userSink: BodySink = nil,
              gate: SinkGate = nil): Future[Response] {.async.} =
  ## The whole response, with its body. With `userSink` and `gate` the
  ## body streams to the sink if the gate lets this response be surfaced, and is buffered
  ## for the policy layer if not. The sink raises `SinkStopSignal` to stop early; the
  ## response is then truncated. One that is `superseded` is dropped without its body.
  var response = f.head
  if gate.superseded(response.status, response):
    f.abort()
    return passed(response)
  # httpVersion is "" here, which passes the gate as config.http is {}.
  if not userSink.isNil and
     gate.wantsDelivery("", response.status, response.headers):
    try:
      await f.eachChunk(proc (chunk: JsObject): Future[void] =
        userSink(joinBytes(jsArray(chunk))))
    except SinkStopSignal: response.bodyTruncated = true
  else:
    # Byte for byte: `res.text()` would decode it as UTF-8, which loses every byte that
    # is not.
    let chunks = jsArray()
    await f.eachChunk(proc (chunk: JsObject): Future[void] {.async.} =
      chunks.push(chunk))
    response.body = joinBytes(chunks).asString
    if response.body.len > 0 and f.isDecoded(readHeaders(f.res)): response.markDecoded()
  return response
