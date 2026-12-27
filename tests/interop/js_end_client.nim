## navi/js client for js_end.sh: how a streamed body and an event stream end. After an
## error every read raises it, and only a complete body has an end.
import std/[options, strutils]
import navi/js

const Base = "http://127.0.0.1:9537"

proc kind(e: ref CatchableError): string =
  # (`e.name` is the static type at the last `raise` on this backend)
  if e of RequestCancelledError: "RequestCancelledError"
  elif e of ResponseTooLargeError: "ResponseTooLargeError"
  elif e of KeyError: "KeyError"
  elif e of IOError: "IOError"
  else: $e.name

template failureOf(body: untyped): string =
  block:
    var got = ""
    try: body
    except CatchableError as e: got = e.kind & ": " & e.msg
    got

proc main() {.async.} =
  let api = newNavi()
  for how in ["cut", "token", "cap", "sink"]:
    var cfg = initNaviConfig()
    if how == "cap": cfg.maxResponseBytes = 1
    let api = newNavi(cfg)
    let token = newCancelToken()
    let sr = await api.stream(GET, Base & (if how == "cut": "/cut" else: "/quiet"),
                              cancel = token)
    var first = ""
    if how == "sink":
      first = failureOf:
        await sr.drain(proc(c: seq[byte]): Future[void] {.async.} =
          raise newException(KeyError, "no"))
    else:
      if how != "cap": doAssert (await sr.readChunk()).len > 0
      if how == "token": token.cancel()
      first = failureOf: discard await sr.readChunk()
    let want = case how
      of "cut": "IOError"
      of "token": "RequestCancelledError"
      of "cap": "ResponseTooLargeError"
      else: "KeyError"
    doAssert want in first, how & ": " & first
    for _ in 1 .. 2:
      let again = failureOf: discard await sr.readChunk()
      doAssert again == first, how & ": then " & again
    echo "stream, ", how, " ok"

  block:                                    # a read that is under way when it is cancelled
    let token = newCancelToken()
    let sr = await api.stream(GET, Base & "/quiet", cancel = token)
    discard await sr.readChunk()
    let pending = sr.readChunk()
    token.cancel()
    let why = failureOf: discard await pending
    doAssert "RequestCancelledError" in why, why
    let opening = newCancelToken()
    let open = api.stream(GET, Base & "/hang", cancel = opening)
    opening.cancel()
    let late = failureOf: discard await open
    doAssert "RequestCancelledError" in late, late
    echo "a cancelled read and a cancelled open ok"

  for reconnect in [false, true]:
    let token = newCancelToken()
    let s = await api.sse(Base & "/quiet", reconnect = reconnect, cancel = token,
                          retryMs = 1, minRetryMs = 1)
    doAssert (await s.next()).get.data == "one"
    let pending = s.next()
    token.cancel()
    let first = failureOf: discard await pending
    doAssert "RequestCancelledError" in first, first
    let again = failureOf: discard await s.next()
    doAssert again == first, again
  block:
    let s = await api.sse(Base & "/cut", reconnect = false)
    doAssert (await s.next()).get.data == "one"
    let first = failureOf: discard await s.next()
    doAssert "IOError" in first, first
    let again = failureOf: discard await s.next()
    doAssert again == first, again
    let shut = await api.sse(Base & "/quiet", reconnect = false)
    discard await shut.next()
    let pending = shut.next()
    shut.close()
    doAssert (await pending).isNone and (await shut.next()).isNone
  echo "event streams ok"
  echo "js end: all checks passed"

proc run() {.async.} =
  try: await main()
  except AssertionDefect as e: echo "failed: ", e.msg      # node shows no Nim message

discard run()
