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

  for url in ["ftp://h/", "ws://h:99999/", "ws://a b/"]:
    discard failure(ValueError): discard await api.websocket(url)
  for url in ["http://h:99999/", "http://a b/"]:
    discard failure(ValueError): discard await api.get(url)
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
  await ws.send("\xEF\xBB\xBFok")
  await ws.close()

proc hits(what: string): Future[int] {.async.} =
  ## What the server has counted: requests by path, or `open` bodies and bytes `sent`.
  return parseInt((await newNavi().get(Base & "/hits?" & what)).body)

proc closed(count = 0): Future[void] {.async.} =
  ## Wait until the server sees no more than `count` endless bodies.
  for _ in 1 .. 50:
    if (await hits("open")) <= count: return
    await after(20)
  doAssert false, "the client still reads"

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
  doAssert (await api.get(Base & "/ok?hello")).body == "hello"
  doAssert (await api.request(HEAD, Base & "/nobody?200")).body == ""
  # An error of the sink ends the body as well.
  discard failure(KeyError):
    discard await newNavi().get(Base & "/endless?" & unannounced,
      sink = proc(c: seq[byte]): Future[void] {.async.} =
        if c.len > 0: raise newException(KeyError, "mine"))
  await closed()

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
  discard failure(ValueError): discard await hostless

template check(name: string, body: untyped) =
  if ($argument()) in name:
    let since = nowMs()
    await body
    echo "OK: ", name, " (", int(nowMs() - since), " ms)"

proc main() {.async.} =
  check("error types", errorTypes())
  check("bytes", byteExact())
  check("size cap", bodyCap())
  check("errors of the runtime", foreignErrors())
  echo "js hostile: all checks passed"

proc run() {.async.} =
  check("errors awaited later", raisedLater())             # with no `try` around it
  try: await main()
  except: echo "failed: ", getCurrentExceptionMsg()        # node shows no Nim message
  {.emit: "process.exit();".}                    # connections the server holds on to

discard run()
