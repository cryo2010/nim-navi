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

proc main() {.async.} =
  template check(name: string, body: untyped) =
    if ($argument()) in name:
      let since = nowMs()
      await body
      echo "OK: ", name, " (", int(nowMs() - since), " ms)"
  check("errors of the runtime", foreignErrors())
  echo "js hostile: all checks passed"

proc run() {.async.} =
  try: await main()
  except: echo "failed: ", getCurrentExceptionMsg()        # node shows no Nim message
  {.emit: "process.exit();".}                    # connections the server holds on to

discard run()
