## navi/js client for js_hostile.sh: whatever the server does, a request ends in time and
## with the documented result or error.
import std/[json, options, strutils, times]
import navi/js

const
  Host = "127.0.0.1:9540"
  Base = "http://" & Host

proc argument(): cstring {.importjs: "(process.argv[2] ?? '')@".}
proc setTimeout(cb: proc (), ms: int) {.importjs: "setTimeout(#, #)".}
proc after(ms: int): Future[void] = newPromise(proc(done: proc()) = setTimeout(done, ms))
proc nowMs(): float = epochTime() * 1000    # float: ms since the epoch overflows a js int

template failure(T: typedesc, body: untyped): string =
  ## The message of the `T` that `body` raises, by type and by name.
  block:
    var why = ""
    try:
      body
      why = "nothing was raised"
    except T as e:
      doAssert $e.name == $T, "a " & $T & " by the name of " & $e.name
      why = e.msg
      if why.len == 0: why = "no message"
    except CatchableError as e: why = "WRONG " & $e.name & ": " & e.msg
    except: why = "NO NIM EXCEPTION: " & getCurrentExceptionMsg()
    doAssert why != "nothing was raised" and not why.startsWith("WRONG") and
      not why.startsWith("NO NIM"), $T & " expected: " & why
    why

var
  doing = ""                                 ## for the hang guard
  ran = 0

proc foreignErrors() {.async.} =             # #578
  let api = newNavi()
  for status in ["204", "205", "304"]:
    let sr = await api.stream.get(Base & "/nobody?" & status)
    doAssert $sr.status == status
    sr.each(chunk): doAssert false, "a chunk of " & $chunk.len
    var calls = 0
    let api = newNavi()
    api.config.throwHttpErrors = false
    let res = await api.get(Base & "/nobody?" & status,
      sink = proc(chunk: seq[byte]): Future[void] {.async.} = inc calls)
    doAssert $res.status == status and res.body == "" and calls == 0
  let head = await api.stream.head(Base & "/ok?hello")
  doAssert (await head.readChunk()).len == 0

  for bad in ["", "<html>oops", "{\"a\":", "{\"a\":1}x"]:
    let res = await api.get(Base & "/ok?" & bad)
    discard failure(JsonParsingError): discard res.data
  doAssert (await api.get(Base & "/ok?\xEF\xBB\xBF[1]")).data == %*[1]
  doAssert (await api.get(Base & "/ok?[3000000000]")).data[0].getBiggestInt == 3000000000

  for url in ["ftp://h/", "ws://h:99999/", "ws://"]:
    discard failure(UrlError): discard await api.websocket(url)
  for url in ["http://h:99999/", "http://"]:
    discard failure(UrlError): discard await api.get(url)
  for name in ["a\r\nb", "a b", ""]:
    let why = failure(ValueError):
      discard await api.get(Base & "/ok", headers = initHeaders({name: "x"}))
    doAssert "invalid header" in why, why
  discard failure(ValueError):
    discard await api.get(Base & "/ok", headers = initHeaders({"a": "x\r\nb: y"}))

proc byteExact() {.async.} =                 # #579
  let api = newNavi()
  for body in ["\x89PNG\xFF\x00\x80\xE9", "\xEF\xBB\xBFtext", "\xFF\xFEa\x00", ""]:
    let res = await api.get(Base & "/bytes?" & body.toHex)
    doAssert res.body == body, res.body.toHex
    doAssert res.headers.get("x-latin") == "caf\xE9 \xFF"
    doAssert res.headers.get("set-cookie") == "a=\xE9"
    doAssert api.cookies[0].value == "\xE9"
  let sent = "caf\xE9 \xC3\xA9 \xFF"
  doAssert (await api.get(Base & "/header", headers = initHeaders({"x-bytes": sent}))).body == sent
  let ws = await api.websocket("ws://" & Host & "/ws?hello")
  let why = failure(ValueError): await ws.send("\xFF")
  doAssert "UTF-8" in why, why
  await ws.send("\xFF", binary = true)
  # Node would throw for this one where nothing can catch it (#617).
  for selected in ["x", "none"]:
    discard failure(IOError):
      discard await api.websocket("ws://" & Host & "/ws-protocol?" & selected)
  # What navi does for that leaves alone the dispatcher that Node would use, with its limits,
  # and does not take that of another undici which the program has loaded.
  {.emit: """globalThis.RealWebSocket = WebSocket;
globalThis.WebSocket = class extends WebSocket {
  constructor(url, init) { super(url, init); globalThis.given = init.dispatcher; }
};
globalThis.major = parseInt(process.versions.undici) < 8 ? 1 : 2;
globalThis.ofNode = globalThis[Symbol.for('undici.globalDispatcher.' + major)];
ofNode.webSocketLimit = 'kept';
globalThis.other = Symbol.for('undici.globalDispatcher.' + (3 - major));
globalThis.before = globalThis[other];
globalThis[other] = {dispatch: () => { throw new Error('of another undici'); }};""".}
  let offer = await api.websocket("ws://" & Host & "/ws-offer")
  doAssert (await offer.receive()).data == "nothing"
  await offer.close()
  proc limit(): cstring {.importjs: "given.webSocketLimit@".}
  doAssert limit() == "kept"
  {.emit: """globalThis.WebSocket = RealWebSocket; delete ofNode.webSocketLimit;
globalThis[other] = before;""".}
  await ws.send("\xEF\xBB\xBFok")
  await ws.close()

proc hits(what: string): Future[int] {.async.} =
  ## What the server has counted: requests by path, or `open` bodies and bytes `sent`.
  return parseInt((await newNavi().get(Base & "/hits?" & what)).body)

proc closed(what = "open"): Future[void] {.async.} =
  ## Wait until the server sees no endless body any more, or no connection to /silent.
  for _ in 1 .. 50:
    if (await hits(what)) == 0: return
    await after(20)
  doAssert false, "the client keeps a connection: " & what

proc bodyCap() {.async.} =                   # #582
  let api = newNavi()
  api.config.maxResponseBytes = 1000
  const unannounced = "connection:%20close"
  for head in [unannounced, "content-length:%203000000000"]:
    discard failure(ResponseTooLargeError):
      discard await api.get(Base & "/endless?" & head)
    discard failure(ResponseTooLargeError):
      discard await api.get(Base & "/endless?" & head,
        sink = proc(c: seq[byte]): Future[void] {.async.} = discard)
    await closed()
  doAssert (await hits("/endless")) == 4       # none was tried again
  doAssert (await hits("sent")) < 50_000_000
  api.config.maxResponseBytes = 5
  api.config.timeouts.total = 5000
  doAssert (await api.get(Base & "/ok?hello")).body == "hello"
  # What the head announces is enough: these bodies stop short of the cap, and hang.
  discard failure(ResponseTooLargeError): discard await api.get(Base & "/stall")
  let sr = await api.stream.get(Base & "/stall")
  discard failure(ResponseTooLargeError): discard await sr.readChunk()
  # But not for a HEAD, nor if it is the size before decoding.
  let head = await api.request(HEAD, Base & "/endless?content-length:%205000")
  doAssert head.headers.get("content-length") == "5000" and head.body == ""
  doAssert (await api.get(Base & "/gzip?hello")).body == "hello"
  # An error of the sink ends the body as well.
  discard failure(KeyError):
    discard await newNavi().get(Base & "/endless?" & unannounced,
      sink = proc(c: seq[byte]): Future[void] {.async.} =
        if c.len > 0: raise newException(KeyError, "mine"))
  await closed()
  # What a sink has got is not sent to it again.
  let before = await hits("/cut")
  var got = 0
  discard failure(IOError):
    discard await newNavi().get(Base & "/cut",
      sink = proc(c: seq[byte]): Future[void] {.async.} = got += c.len)
  doAssert got == 3 and (await hits("/cut")) == before + 1, $got & " bytes"

proc toText(bytes: seq[byte]): string =
  for b in bytes: result.add char(b)

proc never[T](t: typedesc[T]): Future[T] {.importjs: "((t) => new Promise(() => {}))(#)".}

type
  Ending = enum byTotal, byCancel, byClose
  Call = proc (api: Navi, token: CancelToken): Future[void] {.closure.}

proc calls(): seq[(string, Call)] =
  ## Every place where a call can be stuck.
  let drop = proc (c: seq[byte]): Future[void] {.async.} = discard
  template stuck(what: string, body: untyped) =
    let call = proc (api {.inject.}: Navi,
                     token {.inject.}: CancelToken): Future[void] {.async.} = body
    result.add (what, Call(call))
  stuck("head"): discard await api.get(Base & "/silent", cancel = token)
  stuck("body"): discard await api.get(Base & "/stall", cancel = token)
  stuck("sink body"): discard await api.get(Base & "/stall", sink = drop, cancel = token)
  stuck("sink"): discard await api.get(Base & "/ok?x", cancel = token,
    sink = proc (c: seq[byte]): Future[void] = never(void))
  stuck("backoff"): discard await api.get(Base & "/busy", cancel = token)
  stuck("producer"): discard await api.request(POST, Base & "/ok", cancel = token,
    body = proc (): Future[string] {.closure.} = never(string))
  stuck("middleware"):
    api.config.middleware = @[NaviMiddleware(proc (ctx: NaviContext): Future[void] = never(void))]
    discard await api.get(Base & "/ok", cancel = token)
  stuck("stream head"): discard await api.stream.get(Base & "/silent", cancel = token)
  stuck("stream body"):
    let sr = await api.stream.get(Base & "/stall", cancel = token)
    await sr.drain(drop)
  stuck("stream producer"): discard await api.stream.post(Base & "/ok", cancel = token,
    body = proc (): Future[string] {.closure.} = never(string))

proc endings() {.async.} =                   # #580, #581
  const Total = 200
  for ending in Ending:
    for (what, call) in calls():
      doing = what & " by " & $ending
      let busy = await hits("/busy")
      let api = newNavi()
      let token = newCancelToken()
      if ending == byTotal: api.config.timeouts.total = Total
      let started = nowMs()
      let pending = call(api, token)
      {.emit: "`pending`.catch(() => {});".}
      if what == "backoff":                  # there, once the server has answered
        while (await hits("/busy")) == busy: await after(10)
      if ending != byTotal: await after(40)
      case ending
      of byTotal:
        if what == "backoff":                # no time for another try: this one counts
          discard failure(HttpError): await pending
          doAssert nowMs() - started < 1500
          continue
        let why = failure(TimeoutError): await pending
        doAssert why == "navi: request timed out after " & $Total & " ms", what & ": " & why
      of byCancel:
        token.cancel()
        discard failure(RequestCancelledError): await pending
      of byClose:
        api.close()
        if what in ["head", "body", "sink body", "sink"]:      # the server has it (#616)
          discard await hits("")
          token.cancel()
          discard failure(RequestCancelledError): await pending
        else: discard failure(ClientClosedError): await pending
        discard failure(ClientClosedError): discard await api.get(Base & "/ok")
      doAssert nowMs() - started < 1500, what & " by " & $ending
  doAssert (await hits("/busy")) == 3        # one request each, none after the end

  block:                                     # a middleware that goes on alone sends nothing
    let api = newNavi()
    api.config.timeouts.total = 30
    api.config.middleware = @[NaviMiddleware(proc (ctx: NaviContext): Future[void] {.async.} =
      await after(80)
      await ctx.next())]
    discard failure(TimeoutError): discard await api.get(Base & "/late")
    await after(100)
    doAssert (await hits("/late")) == 0
  block:                                     # nor does it go on to the next one
    let api = newNavi()
    let token = newCancelToken()
    var (second, pulls) = (0, 0)
    api.config.middleware = @[
      NaviMiddleware(proc (ctx: NaviContext): Future[void] {.async.} =
        await after(80)
        await ctx.next()),
      NaviMiddleware(proc (ctx: NaviContext): Future[void] {.async.} = inc second)]
    let pending = api.get(Base & "/ok", cancel = token)
    {.emit: "`pending`.catch(() => {});".}
    let uploading = newNavi().request(POST, Base & "/ok", cancel = token,
      body = proc (): Future[string] {.async, closure.} =
        await after(10)
        inc pulls
        return "x")
    {.emit: "`uploading`.catch(() => {});".}
    await after(30)
    token.cancel()
    discard failure(RequestCancelledError): discard await pending
    discard failure(RequestCancelledError): discard await uploading
    let pulled = pulls
    await after(150)
    doAssert second == 0 and pulls <= pulled + 1, $second & ", " & $(pulls - pulled)
  block:                                     # an attempt that is too slow is tried again
    let api = newNavi()
    api.config.timeouts.attempt = 300
    api.config.retry.limit = 2
    api.config.retry.maxDelay = 1
    let before = await hits("/stall")
    let why = failure(TimeoutError): discard await api.get(Base & "/stall")
    doAssert "300 ms" in why, why
    doAssert (await hits("/stall")) == before + 3
    # A stream is one attempt.
    for path in ["/silent", "/stall"]:
      let why = failure(TimeoutError):
        let sr = await api.stream.get(Base & path)
        while (await sr.readChunk()).len > 0: discard
      doAssert "300 ms" in why, why
    doAssert (await hits("/stall")) == before + 4
  for close in [false, true]:                # the opening of a WebSocket
    let api = newNavi()
    if not close: api.config.timeouts.total = 80
    let pending = api.websocket("ws://" & Host & "/silent")
    {.emit: "`pending`.catch(() => {});".}
    await after(40)
    if close:
      api.close()
      discard failure(ClientClosedError): discard await pending
    else: discard failure(TimeoutError): discard await pending
  block:                                     # `attempt` bounds that as well (#633)
    let api = newNavi()
    api.config.timeouts.attempt = 40
    api.config.timeouts.total = 20_000
    let why = failure(TimeoutError): discard await api.websocket("ws://" & Host & "/silent")
    doAssert " 40 ms" in why, why
  await closed("waiting")
  let sr = await newNavi().stream.get(Base & "/endless?connection:%20close")
  await sr.close()
  await sr.close()
  await closed()
  doAssert (await sr.readChunk()).len == 0
  let parent = newNavi()                     # `extend` makes a client of its own
  let child = parent.extend(initNaviConfig())
  parent.close()
  doAssert (await child.get(Base & "/ok?x")).body == "x"

proc closing() {.async.} =                   # #616
  # What the server has goes on to its end when the client is closed. Nothing is sent after.
  for answer in ["200", "302 /after", "503", "401", "sink", "middleware"]:
    doing = "close, " & answer
    let api = newNavi()
    api.config.auth = digestAuth("user", "pass")
    var got = ""
    let sink = proc (c: seq[byte]): Future[void] {.async.} = got.add c.toText
    if answer == "middleware":
      api.config.middleware = @[NaviMiddleware(proc (ctx: NaviContext): Future[void] {.async.} =
        await ctx.next()
        discard await hits("")               # (the close was before this)
        ctx.res.body.add "!")]
    let before = await hits("/held")
    let status = if answer in ["sink", "middleware"]: "200" else: answer.replace(" ", "%20")
    let pending = if answer == "sink": api.get(Base & "/held?" & status, sink = sink)
                  else: api.get(Base & "/held?" & status)
    {.emit: "`pending`.catch(() => {});".}
    while (await hits("/held")) == before: await after(5)
    api.close()
    discard await newNavi().get(Base & "/release")
    case answer
    of "200": doAssert (await pending).body == "held"
    of "sink":
      discard await pending
      doAssert got == "held", got
    of "middleware": doAssert (await pending).body == "held!"
    else: discard failure(ClientClosedError): discard await pending
    doAssert (await hits("/held")) == before + 1 and (await hits("/after")) == 0

proc onceOnly() {.async.} =                  # #613
  # A request with a producer is sent once, as on the native clients, though js holds its
  # body in memory. The answer that would lead to a second one is the caller's.
  type How = enum bySync, byAsync, byStream
  proc send(api: Navi, how: How, target: string): Future[(int, string)] {.async.} =
    var pulls = 0
    let pull: BodyProducer = proc (): string =
      inc pulls
      if pulls == 1: "abc" else: ""
    let pullLater = proc (): Future[string] {.async, closure.} = return pull()
    if how == byStream:
      let sr = await api.stream.put(Base & target, body = pull)
      return (sr.status, (await sr.readChunk()).toText)
    let res = if how == bySync: await api.put(Base & target, body = pull)
              else: await api.put(Base & target, body = pullLater)
    return (res.status, res.body)
  for how in How:
    let api = newNavi()
    api.config.throwHttpErrors = false
    api.config.auth = digestAuth("user", "pass")
    api.config.retry.maxDelay = 1
    for (target, status) in {"/status?503": 503, "/to?307%20/echo": 307, "/to?308%20/echo": 308,
                             "/digest?MD5": 401}:
      let path = target.split('?')[0]
      let sent = await hits(path)
      let (got, _) = await api.send(how, target)
      doAssert got == status, $how & ", " & target & ": " & $got
      doAssert (await hits(path)) == sent + 1, $how & ", " & target
    # This one leaves the body behind.
    let followed = parseJson((await api.send(how, "/to?303%20/echo"))[1])
    doAssert followed["method"].getStr == "GET" and followed["body"].getStr == ""
    doAssert parseJson((await api.send(how, "/echo"))[1])["body"].getStr == "abc"
    let sent = await hits("/hangup")
    discard failure(KeepAliveRaceError): discard await api.send(how, "/hangup")
    doAssert (await hits("/hangup")) == sent + 1, $how
  # A body in memory can be sent again.
  let api = newNavi()
  api.config.throwHttpErrors = false
  api.config.retry.maxDelay = 1
  let sent = await hits("/status")
  discard await api.put(Base & "/status?503", body = "abc")
  doAssert (await hits("/status")) == sent + 3

proc uploads() {.async.} =
  # The length of a body is the runtime's to tell, whatever the caller says (#608).
  let api = newNavi()
  api.config.timeouts.total = 5000
  for length in ["0", "2", "3", "99", "abc", "-1", "3, 3"]:
    for (verb, body) in {POST: "abc", DELETE: "", GET: ""}:
      doing = "content-length " & length & " of a " & $verb
      let seen = (await api.request(verb, Base & "/echo", body = body,
                                    headers = initHeaders({"Content-Length": length}))).data
      doAssert seen["body"].getStr == body
      doAssert seen{"length"}.getStr("0") == $body.len, $seen
  # A form outranks a raw body, also one that encodes to nothing.
  doAssert (await api.post(Base & "/echo", body = "raw", form = @{"": ""})).data["body"].getStr == ""
  # A body in a Nim string takes eight times its size, so navi copies it once at most: when
  # it takes it from the caller, who may go on to change it (#609).
  const size = 300_000
  {.emit: """const slice = Array.prototype.slice; let copies = 0;
Array.prototype.slice = function (...args) {
  if (this.length >= `size`) copies++;
  return slice.apply(this, args);
};""".}
  proc copies(): int {.importjs: "((n) => { copies = 0; return n; })(copies)@".}
  var big = repeat('a', size)
  let json = %*{"a": big}
  let parts = @[filePart("f", "a.txt", big)]
  let api2 = newNavi()
  api2.config.middleware = @[NaviMiddleware(proc (ctx: NaviContext): Future[void] = ctx.next())]
  for client in [api, api2]:
    for (kind, most) in {"string": 1, "form": 2, "json": 0, "multipart": 0, "producer": 0,
                         "stream": 1}:
      doing = "copies of a " & kind
      var pulls = 0
      let pull: BodyProducer = proc (): string =
        inc pulls
        if pulls <= 4: return repeat('a', size div 4)
      let form = @{"a": big}
      let url = Base & "/size"
      discard copies()
      let pending = case kind
        of "string": client.post(url, body = big)
        of "form": client.post(url, form = form)
        of "json": client.post(url, body = json)
        of "multipart": client.post(url, body = parts)
        of "producer": client.post(url, body = pull)
        else: nil
      if kind == "stream": discard await client.stream.post(url, body = big)
      else:
        let got = parseInt((await pending).body)
        doAssert got >= size, $got
      let n = copies()
      doAssert n <= most, doing & ": " & $n
  # What the caller does to it after the call is not sent.
  let pending = api.post(Base & "/echo", body = big)
  big[0] = 'z'
  doAssert (await pending).data["body"].getStr[0] == 'a'
  {.emit: "Array.prototype.slice = slice;".}

proc eventStreams() {.async.} =              # #585
  let api = newNavi()
  let why = failure(TimeoutError):
    discard await api.sse(Base & "/silent", idleTimeoutMs = 50)
  doAssert "timed out" in why, why
  block:                                     # silence: raise, or connect again
    let once = await api.sse(Base & "/events", idleTimeoutMs = 1000, reconnect = false)
    doAssert (await once.next()).isSome
    for _ in 1 .. 2: discard failure(TimeoutError): discard await once.next()
    let before = await hits("/events")
    let events = await api.sse(Base & "/events", idleTimeoutMs = 1000, retryMs = 1, minRetryMs = 1)
    for n in 1 .. 3: doAssert (await events.next()).get.data == $(before + n)
    events.close()
    doAssert (await events.next()).isNone
  block:                                     # for 45 s, and not by the request timeouts
    {.emit: """globalThis.realTimeout = globalThis.setTimeout; globalThis.asked = [];
globalThis.setTimeout = (cb, ms) => { asked.push(ms); return realTimeout(cb, ms); };""".}
    proc asked(ms: int): int {.importjs: "asked.filter((n) => n === #).length".}
    let api = newNavi()
    api.config.timeouts.total = 300
    api.config.timeouts.attempt = 300
    let events = await api.sse(Base & "/events", reconnect = false)
    doAssert asked(45_000) == 1
    await after(400)
    doAssert (await events.next()).isSome
    doAssert asked(45_000) == 2 and asked(300) == 0
    events.close()
    {.emit: "globalThis.setTimeout = realTimeout;".}
  block:                                     # the caller may take longer than the server may
    let api = newNavi()
    api.config.maxResponseBytes = 5          # not for a stream without an end
    let events = await api.sse(Base & "/events-two", idleTimeoutMs = 1000, reconnect = false)
    doAssert (await events.next()).get.data == "one"
    await after(1300)
    doAssert (await events.next()).get.data == "two"
    events.close()
  block:                                     # the last event seen goes with a reconnect
    let events = await api.sse(Base & "/events-id", lastEventId = "x\xC3\xA9", minRetryMs = 1)
    for seen in ["x\xC3\xA9", "1", "2"]:
      let data = (await events.next()).get.data
      doAssert data == "after " & seen, data
    events.close()
  block:                                     # many at once leave the event loop its turns (#614)
    {.emit: """globalThis.turns = 0;
const turn = () => { turns++; globalThis.turning = setImmediate(turn); };
turn();""".}
    proc turns(): int {.importjs: "turns@".}
    let events = await api.sse(Base & "/events-many?20", reconnect = false)
    let ws = await api.websocket("ws://" & Host & "/ws-many?20")
    let body = await api.stream.get(Base & "/chunks-many?20")
    await after(100)                         # all have arrived, of each
    for what in ["event", "message", "chunk"]:
      var before, got = 0
      while got < 20:
        case what
        of "event": doAssert (await events.next()).isSome
        of "message": doAssert (await ws.receive()).data == "x"
        else:
          if (await body.readChunk()).len == 0: break      # Node before 26 joins them
        inc got
        if got == 1: before = turns()
        let since = nowMs()
        while nowMs() - since < 3: discard   # a caller that is busy
      doAssert turns() - before >= got - 5, $(turns() - before) & " turns, " & what
    await ws.close()
    {.emit: "clearImmediate(turning);".}
  for missing in ["setImmediate", "MessageChannel"]:       # as in a browser, and in Workers
    {.emit: "(globalThis.kept ??= {})[toJSStr(`missing`)] = globalThis[toJSStr(`missing`)];".}
    {.emit: "globalThis[toJSStr(`missing`)] = undefined;".}
    await after(5)                           # (more than a slice)
    doAssert (await api.get(Base & "/ok?x")).body == "x", missing
  {.emit: "Object.assign(globalThis, kept);".}
  for path in ["/events", "/events-once"]:   # wake a read, and the wait for a reconnect
    for ending in Ending:
      let api = newNavi()
      let token = newCancelToken()
      let events = await api.sse(Base & path, cancel = token)
      doAssert (await events.next()).isSome
      let pending = events.next()
      {.emit: "`pending`.catch(() => {});".}
      await after(30)
      let started = nowMs()
      discard failure(ValueError): discard await events.next()
      case ending
      of byTotal: events.close()
      of byCancel: token.cancel()
      of byClose: api.close()
      if ending == byCancel:
        for _ in 1 .. 2: discard failure(RequestCancelledError): discard await pending
      else: doAssert (await pending).isNone and (await events.next()).isNone
      doAssert nowMs() - started < 1000
      doAssert (await hits("/events-once")) <= 3
  block:                                     # an open WebSocket outlives its client
    let api = newNavi()
    let ws = await api.websocket("ws://" & Host & "/ws?hello")
    api.close()
    doAssert (await ws.receive()).data == "hello"
    let pending = ws.receive()
    discard failure(ValueError): discard await ws.receive()
    await ws.close()
    discard failure(IOError): discard await pending

proc redirects() {.async.} =                 # #584
  let api = newNavi()
  # A login: the cookie comes with the redirect, and goes with the next hop already.
  let home = (await api.post(Base & "/to?302%20/echo", body = "user=me")).data
  doAssert home["method"].getStr == "GET" and home["body"].getStr == ""
  doAssert home["cookie"].getStr == "session=abc"          # not `own`, whose path is /to
  doAssert api.cookies.len == 2
  # Each hop gets them once.
  let twice = (await api.get(Base & "/to?302%20/to?302%2520/echo")).data
  doAssert twice["cookie"].getStr == "session=abc", twice["cookie"].getStr
  let kept = (await api.post(Base & "/to?307%20/echo", body = "user=me")).data
  doAssert kept["method"].getStr == "POST" and kept["body"].getStr == "user=me"
  let json = (await api.post(Base & "/to?302%20/echo", body = %*{"a": 1})).data
  doAssert "type" notin json
  let before = await hits("/ok")
  for (verb, status) in [(HEAD, 303), (HEAD, 302)]:
    # A GET would have the body of /ok, which is counted apart from /to.
    let res = await api.request(verb, Base & "/to?" & $status & "%20/ok?x")
    doAssert res.status == 200 and res.body == ""
  doAssert (await hits("/ok")) == before + 2
  for location in ["ftp://h.test/", "file:///etc/passwd", "data:text/plain,x"]:
    discard failure(UrlError): discard await api.get(Base & "/to?302%20" & location)
  # Credentials stay with their origin, cookies with their host.
  let auth = initHeaders({"authorization": "Bearer x"})
  let same = (await api.get(Base & "/to?302%20/echo", headers = auth)).data
  doAssert same["auth"].getStr == "Bearer x"
  let other = (await api.get(Base & "/to?302%20http://localhost:9540/echo", headers = auth)).data
  doAssert other["host"].getStr == "localhost:9540"
  doAssert "auth" notin other and "cookie" notin other

  # The other ways to send a request do the same.
  let sr = await api.stream.post(Base & "/to?302%20/echo", body = "x")
  doAssert "session=abc" in (await sr.readChunk()).toText
  var got = ""
  let res = await api.get(Base & "/to?302%20/echo",
    sink = proc (c: seq[byte]): Future[void] {.async.} = got.add c.toText)
  doAssert res.status == 200 and "session=abc" in got
  let events = await api.sse(Base & "/to?302%20/events-echo", reconnect = false)
  doAssert (await events.next()).get.data == "session=abc"

  api.config.throwHttpErrors = false
  api.config.maxRedirects = 0
  let first = await api.get(Base & "/to?302%20/echo")
  doAssert first.status == 302 and first.headers.get("location") == "/echo"
  api.config.maxRedirects = 5
  doAssert (await api.get(Base & "/loop")).headers.get("location") == "/loop?6"
  let tried = await hits("/to")
  discard failure(UrlError): discard await api.get(Base & "/to?302%20http://:80/x")
  doAssert (await hits("/to")) == tried + 1  # a ValueError would come again
  let after302 = await api.get(Base & "/endless?302%20location:%20/ok?x%0D%0Aconnection:%20close")
  doAssert after302.body == "x"
  await closed()                             # the body of a hop is not read

  # A browser does not let a script set a Cookie header. It keeps cookies and redirects
  # to itself, so navi leaves both to it.
  {.emit: "const real = globalThis.Request; globalThis.Request = function () { return {headers: new Headers()}; };".}
  let browser = newNavi()
  {.emit: "globalThis.Request = real;".}
  browser.config.maxRedirects = 0
  doAssert (await browser.get(Base & "/to?302%20/echo")).status == 200
  doAssert browser.cookies.len == 0

const hostForms = {                          # Location: the host that `fetch` dials
  "http://evil.test\\.good.test/x": "evil.test",
  "http://evil.test\\@good.test/x": "evil.test",
  "http:\\\\evil.test\\good.test/": "evil.test",
  "\\\\evil.test/good.test": "evil.test",
  "/\\evil.test/": "evil.test",
  "/\t/evil.test/": "evil.test",
  "///evil.test/": "evil.test",
  "http://good.test@evil.test/": "evil.test",
  "http://good.test:80@evil.test/": "evil.test",
  "http://a@good.test:80\\@evil.test/": "good.test",
  "http://a@b@good.test/": "good.test",
  "http://evil.test#@good.test/": "evil.test",
  "http://evil.test?@good.test/": "evil.test",
  "http:evil.test/": "good.test",            # relative, since the scheme is the same
  "http:/evil.test/": "good.test",
  "https:evil.test/": "evil.test",
  "https:/evil.test/": "evil.test",
  "  http://evil.test/ ": "evil.test",
  "http://go\tod.test/": "good.test",
  "ht\ttp://good.test/": "good.test",
  "http://GOOD.test/": "good.test",
  "http://%67ood.test/": "good.test",
  "http://%65vil.test%2f.good.test/": "",     # refused
  "http://evil.test%00.good.test/": "",
  "http://\xEF\xBD\x87ood.test/": "good.test",      # a full-width g
  "http://good\xE3\x80\x82test/": "good.test",      # an ideographic full stop
  "http://good.test./": "good.test.",
  "http://good.test:80/": "good.test",
  "http://good.test:/": "good.test",
  "http://good.test:0080/": "good.test",
  "http://good.test:81/": "good.test:81",
  "http://0x7f.1/": "127.0.0.1",
  "http://0177.0.0.1/": "127.0.0.1",
  "http://2130706433/": "127.0.0.1",
  "http://127.1/": "127.0.0.1",
  "http://[0:0:0:0:0:0:0:1]/": "[::1]",
  "http://[::ffff:127.0.0.1]/": "[::ffff:7f00:1]"}

proc urlForms() {.async.} =
  # navi has to see the host that `fetch` dials, or a server gets the cookies and the
  # credentials of another, or sets some for it. `fetch` is a stand-in here that answers
  # good.test/start with the redirect.
  {.emit: """globalThis.realFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const u = new URL(url);
  if (u.href !== url || u.username) throw new Error('not as fetch would write it: ' + url);
  asked.push({host: u.host, cookie: init.headers.get('cookie') ?? '',
    auth: init.headers.get('authorization') ?? ''});
  if (u.pathname === '/start')
    return new Response(null, {status: 302, headers: {location: next, 'set-cookie': 'secret=1; Path=/'}});
  return new Response('ok', {headers: {'set-cookie': 'planted=1; Path=/'}});
};
globalThis.asked = [];""".}
  proc setNext(location: cstring) {.importjs: "(globalThis.next = #, asked.length = 0)".}
  proc last(field: cstring): cstring {.importjs: "asked.at(-1)[#]".}
  proc count(): int {.importjs: "asked.length@".}
  proc latin1(s: string): cstring {.importjs: "Array.from(#, (b) => String.fromCharCode(b)).join('')".}
  let auth = initHeaders({"authorization": "Bearer x"})
  for (location, host) in hostForms:
    let api = newNavi()
    setNext(latin1(location))
    if host == "":
      discard failure(UrlError): discard await api.get("http://good.test/start", headers = auth)
      doAssert count() == 1, location
      continue
    # Any space around a header value is gone before navi sees it.
    discard await api.get("http://good.test/start", headers = auth)
    doAssert count() == 2 and last("host") == cstring(host), location & " went to " & $last("host")
    let bare = host.replace(":81", "")
    doAssert last("cookie") == (if bare == "good.test": cstring"secret=1" else: ""), location
    doAssert last("auth") == (if host == "good.test": cstring"Bearer x" else: ""), location
    for c in api.cookies:
      let owner = if c.name == "secret": "good.test" else: bare.strip(chars = {'[', ']'})
      doAssert c.domain == owner, location & ": " & c.name & " for " & c.domain
  # The same for the URL of the caller, of an event stream and of a WebSocket.
  let api = newNavi()
  setNext("/")
  discard await api.get("http://good.test/start")
  let before = count()
  discard failure(UrlError): discard await api.get("http://evil.test\\.good.test/")
  discard failure(UrlError): discard await api.sse("http://evil.test\\.good.test/")
  doAssert count() == before                 # refused, as on the native clients
  const wide = "://\xEF\xBD\x87ood.test/"    # a host that the runtime rewrites
  discard await api.get("http" & wide)
  doAssert last("host") == "good.test" and "secret=1" in $last("cookie")
  discard failure(IOError): discard await api.sse("http" & wide)
  doAssert last("host") == "good.test" and "secret=1" in $last("cookie")
  {.emit: """globalThis.RealSocket = globalThis.WebSocket;
globalThis.WebSocket = class { constructor(url) { asked.push({host: url}); throw new Error('no'); } };""".}
  discard failure(ValueError): discard await api.websocket("ws://u:p@" & wide[3 .. ^1] & "#x")
  doAssert last("host") == "ws://good.test/", $last("host")
  {.emit: "globalThis.fetch = realFetch; globalThis.WebSocket = RealSocket;".}

  # And once with the real one: the hop goes to 127.0.0.1, not to localhost.
  let real = newNavi()
  discard await real.get("http://localhost:9540/to?200%20/")
  doAssert real.cookies.len == 2
  let echoed = (await real.get("http://localhost:9540/to?302%20http://" & Host &
    "%5C@localhost:9540/echo")).data
  doAssert echoed["host"].getStr == Host and "cookie" notin echoed

proc digest() {.async.} =                    # #586
  let api = newNavi()
  api.config.auth = digestAuth("user", "pass")
  api.config.throwHttpErrors = false
  for target in ["/digest?MD5", "/digest?SHA-256", "/digest?MD5 \xC3\xA9'", "/to?302%20/digest?MD5",
                 "/digest?Basic+MD5", "/digest?SHA-256+MD5", "/digest?MD5+SHA-256",
                 "/digest?MD5+SHA-512-256", "/digest?SHA-512-256+Basic+SHA-256"]:
    let sent = await hits("/digest")
    doAssert (await api.get(Base & target)).body == "in:", target
    doAssert (await hits("/digest")) == sent + 2          # one challenge, one answer
  doAssert (await api.post(Base & "/digest?MD5", body = "hello")).body == "in:hello"
  var got = ""
  discard await api.get(Base & "/digest?MD5",
    sink = proc (c: seq[byte]): Future[void] {.async.} = got.add c.toText)
  doAssert got == "in:", got
  let sr = await api.stream.get(Base & "/digest?MD5")
  doAssert sr.status == 200 and (await sr.readChunk()).toText == "in:"
  # An answer is for one target: neither another origin nor the next hop gets it.
  for target in ["http://localhost:9540/echo", "/echo"]:
    let there = (await api.get(Base & "/digest?MD5%20302%20" & target)).data
    doAssert there["method"].getStr == "GET" and "auth" notin there, $there
  let challenge = "/endless?401%20www-authenticate:%20Digest%20realm=%22a%22,nonce=%22b%22"
  doAssert (await api.get(Base & challenge)).body == "let in"
  await closed()                             # the body of the 401 is not read
  block:                                     # the caller's own credentials stand
    let sent = await hits("/digest")
    let res = await api.get(Base & "/digest?MD5", headers = initHeaders({"authorization": "Bearer x"}))
    doAssert res.status == 401 and (await hits("/digest")) == sent + 1
  # A challenge that cannot be met is the caller's, as is one of another origin.
  for (target, requests) in [("/digest?SHA-512", 1),
                             ("/to?302%20http://localhost:9540/digest?MD5", 1)]:
    let sent = await hits("/digest")
    let res = await api.get(Base & target)
    doAssert res.status == 401 and res.body == "who are you?"
    doAssert (await hits("/digest")) == sent + requests
  api.config.auth = digestAuth("user", "wrong")
  let sent = await hits("/digest")
  doAssert (await api.get(Base & "/digest?MD5")).status == 401
  doAssert (await hits("/digest")) == sent + 2
  block:                                     # what a browser is told about its cookies (#610)
    {.emit: """globalThis.realFetch = globalThis.fetch; globalThis.modes = [];
globalThis.fetch = (url, init) => { modes.push(init.credentials); return realFetch(url, init); };""".}
    proc modes(): cstring {.importjs: "modes.splice(0).join(' ')@".}
    let api = newNavi()
    discard await api.get(Base & "/ok")
    doAssert modes() == "include"
    api.config.auth = digestAuth("user", "pass")
    discard await api.get(Base & "/digest?MD5")
    doAssert modes() == "omit omit"          # with cookies, Chrome keeps the 401 to itself
    discard await api.get(Base & "/ok", headers = initHeaders({"authorization": "Bearer x"}))
    doAssert modes() == "include"
    {.emit: "globalThis.fetch = realFetch;".}

proc misuse() {.async.} =
  # What the caller gets wrong is an error of the documented type as well.
  let api = newNavi()
  for verb in [GET, HEAD]:                   # `fetch` refuses these
    let before = await hits("/ok")
    discard failure(ValueError): discard await api.request(verb, Base & "/ok", body = "x")
    discard failure(ValueError): discard await api.stream(verb, Base & "/ok", body = "x")
    doAssert (await hits("/ok")) == before
  let ws = await api.websocket("ws://" & Host & "/ws?hello")
  for reason in ["\xFF", repeat('x', 124)]:
    discard failure(ValueError): await ws.close(closeNormal, reason)
  doAssert (await ws.receive()).data == "hello"            # still open
  await ws.close(closeNormal, "\xC3\xA9")
  # Whatever a sink throws ends the body.
  let raw = proc (c: seq[byte]): Future[void] {.async.} =
    if c.len > 0: {.emit: "throw new TypeError('raw');".}
  let defect = proc (c: seq[byte]): Future[void] {.async.} =
    if c.len > 0: raise newException(IndexDefect, "mine")
  const url = Base & "/endless?connection:%20close"
  let why = failure(IOError): discard await api.get(url, sink = raw)
  doAssert "raw" in why, why
  let sr = await api.stream.get(url)
  for _ in 1 .. 2: discard failure(IOError):
    if sr.status == 200: await sr.drain(raw)
  await closed()
  for pull in [false, true]:
    try:
      if pull: await (await api.stream.get(url)).drain(defect)
      else: discard await api.get(url, sink = defect)
      doAssert false, "nothing was raised"
    except IndexDefect: discard
    await closed()

proc dropped() {.async.} =
  # A handle that the caller drops is collected, and with it the connection goes, though
  # the client and the token live on.
  proc collect() {.importjs: "globalThis.gc()@".}
  proc holds(api: Navi): int {.importjs: "#.closing.hooks.length".}
  let api = newNavi()
  let token = newCancelToken()
  proc open() {.async.} =
    for _ in 1 .. 20:
      discard await api.stream.get(Base & "/endless?connection:%20close", cancel = token)
      discard await api.sse(Base & "/events", cancel = token)
  await open()
  for _ in 1 .. 100:
    if (await hits("open")) == 0 and api.holds == 0: break
    collect()
    await after(20)
  await closed()
  doAssert api.holds == 0, $api.holds & " handles are still held"
  # One that is kept can still be ended.
  let sr = await api.stream.get(Base & "/endless?connection:%20close")
  collect()
  api.close()
  discard failure(ClientClosedError): discard await sr.readChunk()

proc errorTypes() {.async.} =                # #583
  let api = newNavi()
  block:                                     # every read has the type, the first one and
    let sr = await api.stream.get(Base & "/cut")               # those that repeat it
    for _ in 1 .. 2:
      discard failure(IOError):
        while (await sr.readChunk()).len > 0: discard
    discard failure(IOError): await sr.drain(
      proc(c: seq[byte]): Future[void] {.async.} = discard)
  block:
    let sr = await api.stream.get(Base & "/ok?x")
    discard failure(KeyError): sr.each(chunk): raise newException(KeyError, "mine")
    discard failure(KeyError): discard await sr.readChunk()
  block:
    let token = newCancelToken()
    let sr = await api.stream.get(Base & "/ok?x", cancel = token)
    token.cancel()
    for _ in 1 .. 2: discard failure(RequestCancelledError): discard await sr.readChunk()
  block:
    let api = newNavi()
    api.config.maxResponseBytes = 2
    let sr = await api.stream.get(Base & "/ok?long")
    for _ in 1 .. 2: discard failure(ResponseTooLargeError): discard await sr.readChunk()
  block:
    let token = newCancelToken()
    for cancelled in [false, true]:
      let events = await api.sse(Base & "/events-cut", reconnect = cancelled, cancel = token)
      doAssert (await events.next()).get.data == "one"
      if cancelled: token.cancel()
      for _ in 1 .. 2:
        if cancelled:
          discard failure(RequestCancelledError): discard await events.next()
        else:
          discard failure(IOError): discard await events.next()
  block:
    let ws = await api.websocket("ws://" & Host & "/ws?hello", maxMessageBytes = 3)
    for _ in 1 .. 2: discard failure(WsMessageTooLarge): discard await ws.receive()

proc raisedLater() {.async.} =
  # Nim's `raise` looks for a `try` that is under way and throws a plain JS error without
  # one. It misses the one around an `await` that starts only after the request has failed.
  let api = newNavi()
  let ws = await api.websocket("ws://" & Host & "/ws?hello", maxMessageBytes = 3)
  let missing = api.get(Base & "/status?404")
  let tooLong = ws.receive()
  let refused = api.request(GET, Base & "/ok", trailers = initHeaders({"a": "b"}))
  let hostless = api.get("http:///")
  let quiet = proc(f: Future[Response]) = {.emit: "`f`.catch(() => {});".}
  for f in [missing, refused, hostless]: quiet(f)
  {.emit: "`tooLong`.catch(() => {});".}
  await after(50)
  discard failure(HttpError): discard await missing
  discard failure(WsMessageTooLarge): discard await tooLong
  discard failure(ValueError): discard await refused
  discard failure(UrlError): discard await hostless

template check(name: string, body: untyped) =
  if ($argument()) in name:
    doing = name
    inc ran
    let since = nowMs()
    await body
    echo "OK: ", name, " (", int(nowMs() - since), " ms)"

proc main() {.async.} =
  check("error types", errorTypes())
  check("bytes", byteExact())
  check("size cap", bodyCap())
  check("timeout, cancel, close", endings())
  check("closed client", closing())
  check("sent once", onceOnly())
  check("uploads", uploads())
  check("event streams", eventStreams())
  check("redirects", redirects())
  check("forms of a URL", urlForms())
  check("digest", digest())
  check("misuse", misuse())
  check("dropped handles", dropped())
  check("errors of the runtime", foreignErrors())
  doAssert ran > 0, "no check by the name of " & $argument()
  echo "js hostile: all checks passed"

proc run() {.async.} =
  setTimeout(proc () =
    echo "failed: a call hangs: ", doing
    {.emit: "process.exit(1);".}, 60_000)
  # Node 26 can leave a request on an idle connection for seconds while nothing else wakes
  # its event loop, a bare `fetch` too.
  {.emit: "setInterval(() => {}, 5).unref();".}
  check("errors awaited later", raisedLater())             # with no `try` around it
  try: await main()
  except Defect as e: echo "failed: ", e.msg               # node shows no Nim message
  except: echo "failed: ", getCurrentExceptionMsg()
  {.emit: "process.exit();".}                    # connections the server holds on to

discard run()
