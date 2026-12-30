## A request or `stream()` over HTTP/3 that is given up resets its stream and leaves the
## connection to the others; one that waited for the same connect does not fail with it;
## and an event stream whose read is parked on a stream that goes away reconnects. For both
## async clients: -d:naviGiveUpChronos selects chronos. run.sh starts silent_origin.py behind
## Caddy's /silent and /quiet-sse.
import std/[options, os, strutils]
when defined(naviGiveUpChronos):
  import navi/chronos
  proc pause(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))
else:
  import navi/asyncdispatch
  proc pause(ms: int): Future[void] = sleepAsync(ms)
import navi/core/cancel
import navi/core/response as naviresp

proc settled[T](fut: Future[T], ms: int): Future[bool] {.async.} =
  ## Whether `fut` ends in time, in whatever way.
  for _ in 1 .. ms div 10:
    if fut.finished: break
    await pause(10)
  return fut.finished

const origin = "https://localhost:4433"

proc seen(what: string): int = readFile(getEnv("NAVI_H3_SILENT_LOG")).count(what & "\n")

proc comes(what: string, n: int): Future[bool] {.async.} =
  for _ in 1 .. 300:
    if seen(what) >= n: return true
    await pause(10)
  return false

proc client(total = 0): Future[Navi] {.async.} =
  var cfg = initNaviConfig()
  cfg.tls.caFile = getEnv("NAVI_H3_CA")
  cfg.http = {H1, H2, H3}
  cfg.retry.limit = 0
  cfg.timeouts = default(typeof(cfg.timeouts))
  cfg.timeouts.total = total
  let api = newNavi(cfg)
  let warm = await api.get(origin & "/")               # learns the Alt-Svc
  doAssert warm.httpVersion == "HTTP/2"
  return api

proc main() {.async.} =
  block:                                   # a verify callback with a bug (#506)
    let api = await client()
    api.config.tls.verifyCallback = proc(leafDer: string): bool =
      let at = leafDer.len + 1
      leafDer[at] == 'x'
    var why: seq[string]
    for request in @[api.get(origin & "/"), api.get(origin & "/")]:
      doAssert await settled(request, 3000), "the h3 connect goes on, or is repeated"
      try: why.add (await request).httpVersion
      except CatchableError as e: why.add e.msg
    for got in why: doAssert "the verify callback failed: index" in got, $why
    await api.close()
  echo "a verify callback with a bug failed the requests that shared the h3 connect"

  for viaToken in [false, true]:
    let api = await client(if viaToken: 0 else: 600)
    doAssert (await api.get(origin & "/")).httpVersion == "HTTP/3"
    let before = seen("gone /silent")
    let token = newCancelToken()
    let asking = api.get(origin & "/silent", cancel = token)
    doAssert await comes("open /silent", before + 1)
    if viaToken: token.cancel()
    doAssert await settled(asking, 3000)
    try:
      discard await asking
      doAssert false, "it was answered"
    except RequestCancelledError: doAssert viaToken
    except naviresp.TimeoutError: doAssert not viaToken
    doAssert await comes("gone /silent", before + 1), "the h3 stream was not reset"
    let after = await api.get(origin & "/")
    doAssert after.status == 200 and after.httpVersion == "HTTP/3"
    await api.close()
  echo "a request that was given up reset its stream"

  for viaToken in [false, true]:           # `stream()`, while it waits for the headers
    let api = await client(if viaToken: 0 else: 600)
    doAssert (await api.get(origin & "/")).httpVersion == "HTTP/3"
    let opened = seen("open /silent")
    let before = seen("gone /silent")
    let token = newCancelToken()
    let opening = api.stream.get(origin & "/silent", cancel = token)
    doAssert await comes("open /silent", opened + 1)
    if viaToken: token.cancel()
    doAssert await settled(opening, 3000)
    try:
      discard await opening
      doAssert false, "it was answered"
    except RequestCancelledError: doAssert viaToken
    except naviresp.TimeoutError: doAssert not viaToken
    doAssert await comes("gone /silent", before + 1), "the h3 stream was not reset"
    let after = await api.get(origin & "/")
    doAssert after.status == 200 and after.httpVersion == "HTTP/3"
    await api.close()
  echo "a stream() that was given up reset its stream"

  for whoCancels in 0 .. 1:
    let api = await client()
    let tokens = [newCancelToken(), newCancelToken()]
    let requests = [api.get(origin & "/", cancel = tokens[0]),    # opens the connection
                    api.get(origin & "/", cancel = tokens[1])]    # waits for it
    tokens[whoCancels].cancel()
    try:
      discard await requests[whoCancels]
      doAssert false, "it was not cancelled"
    except RequestCancelledError: discard
    doAssert await settled(requests[1 - whoCancels], 5000)
    doAssert (await requests[1 - whoCancels]).status == 200
    await api.close()
  echo "the other request on the same connect was answered"

  let api = await client()
  let events = await api.sse(origin & "/quiet-sse", idleTimeoutMs = 500)
  for _ in 1 .. 2:                                     # the second after a reconnect
    let next = events.next()
    doAssert await settled(next, 8000), "the event stream hangs"
    doAssert (await next).get.data == "one"
  doAssert seen("open /quiet-sse") >= 2
  await events.close()
  await api.close()
  echo "an idle event stream reconnected"
  echo "NAVI HTTP/3 GIVE UP OK"

waitFor main()
