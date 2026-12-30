## navi/js included middleware, run under Node (see js_mw.sh): what `mw.cache` needs to
## know about the sending comes from `fetch` here, and `mw.rateLimit` has to end its own
## wait, since no guard around the request does.

import std/strutils
import navi/js
import navi/js/mw

const base = "http://127.0.0.1:9523"

proc withMw(mws: varargs[NaviMiddleware]): Navi =
  var cfg = initNaviConfig()
  cfg.middleware = @mws
  cfg.throwHttpErrors = false
  newNavi(cfg)

proc get(api: Navi, path: string, name = "", value = ""): Future[string] {.async.} =
  ## The body, which is "<path> <number of the request>" unless noted.
  var fields = initHeaders()
  if name.len > 0: fields[name] = value
  return (await api.request(GET, base & path, headers = fields)).body

proc cacheWorks() {.async.} =
  let store = newCacheStore()
  let api = withMw(cache(store))
  let one = await api.get("/one")
  doAssert one.startsWith("/one ")
  doAssert (await api.get("/one")) == one, "no hit"
  # credentials (#543)
  let alice = await api.get("/one", "authorization", "Bearer ALICE")
  doAssert alice != one
  doAssert (await api.get("/one", "authorization", "Bearer BOB")) notin [one, alice]
  doAssert (await api.get("/one", "authorization", "Bearer ALICE")) == alice
  doAssert (await withMw(bearer("EVE"), cache(store)).get("/one")) notin [one, alice]
  # the cookies of the jar (#543)
  let anonymous = await api.get("/vary-cookie")
  doAssert (await api.get("/vary-cookie")) == anonymous
  discard await api.get("/login")
  doAssert (await api.get("/vary-cookie")) != anonymous
  # a redirect (#544)
  let first = await api.get("/redirect")
  doAssert first.startsWith("/one ")
  doAssert (await api.get("/redirect")) != first, "the redirect's target was stored"
  # invalidation and request directives (#546)
  let now = await api.get("/one", "cache-control", "no-cache")
  doAssert now != one
  doAssert (await api.get("/one")) == now
  discard await api.request(PUT, base & "/one", body = "x")
  doAssert (await api.get("/one")) != now, "a PUT did not invalidate"
  let miss = await api.request(GET, base & "/never", headers =
    {"cache-control": "only-if-cached"}.initHeaders)
  doAssert miss.status == 504
  # a sink (#588)
  var got = ""
  proc sink(data: seq[byte]): Future[bool] {.async.} =
    for b in data: got.add char(b)
    return false
  let sunk = await api.request(GET, base & "/sink", initHeaders(), "", sink)
  doAssert sunk.body == "" and got.startsWith("/sink "), "network: " & got
  let stored = await api.get("/sink")
  doAssert stored.startsWith("/sink ") and stored != got
  got = ""
  let hit = await api.request(GET, base & "/sink", initHeaders(), "", sink)
  doAssert hit.body == "" and hit.bodyTruncated and got == stored, "hit: " & got
  # revalidation
  let tagged = await api.get("/etag")
  doAssert (await api.get("/etag")) == tagged
  echo "OK: mw.cache"

proc outcome(f: Future[Response]): Future[string] {.async.} =
  try:
    discard await f
    return "ok"
  except TimeoutError: return "timeout"
  except RequestCancelledError: return "cancelled"

proc rateLimitWorks() {.async.} =
  let canned: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    ctx.res = initResponse(200, "OK", "HTTP/1.1", initHeaders(), "ok")
  let api = withMw(rateLimit(perSec = 1, burst = 1), canned)
  doAssert (await outcome(api.request(GET, base))) == "ok"
  let token = newCancelToken()
  var late, cancelled: seq[Future[string]]
  for _ in 0 ..< 10: cancelled.add outcome(api.request(GET, base, cancel = token))
  api.config.timeouts.total = 50
  for _ in 0 ..< 10: late.add outcome(api.request(GET, base))
  token.cancel()
  for f in cancelled: doAssert (await f) == "cancelled"
  for f in late: doAssert (await f) == "timeout"
  api.config.timeouts.total = 10_000      # what gave up would have been 20 s of debt
  doAssert (await outcome(api.request(GET, base))) == "ok"
  echo "OK: mw.rateLimit"

proc failed() {.importjs: "(process.exitCode = 1)".}

proc main() {.async.} =
  try:
    await cacheWorks()
    await rateLimitWorks()
  except CatchableError, AssertionDefect:     # node prints a Nim exception as "#<Object>"
    echo getCurrentExceptionMsg()
    failed()

discard main()
