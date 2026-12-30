## navi/js included middleware, run under Node (see js_mw.sh): what `mw.cache` needs to
## know about the sending comes from `fetch` here, and `mw.rateLimit` has to end its own
## wait, since no guard around the request does.

import std/[importutils, strutils]
import navi/js
import navi/js/mw

privateAccess(CancelToken)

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

proc setDocument() {.importjs: "(globalThis.document = {})".}
proc delDocument() {.importjs: "(delete globalThis.document)".}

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
  # In a browser nobody can tell which cookies were sent.
  setDocument()
  let browser = withMw(cache())
  delDocument()
  doAssert (await browser.get("/vary-cookie")) != (await browser.get("/vary-cookie"))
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

proc nowMs(): float {.importjs: "performance.now()".}
proc sleep(ms: int): Future[void] {.importjs: "(new Promise(r => setTimeout(r, #)))".}
proc timers(): int {.importjs:
  "(process.getActiveResourcesInfo().filter(x => x === 'Timeout').length)".}

proc rateLimitWorks() {.async.} =
  let canned: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    ctx.res = initResponse(200, "OK", "HTTP/1.1", initHeaders(), "ok")
  let limit = rateLimit(perSec = 1, burst = 1)
  let api = withMw(limit, canned)
  let hasty = withMw(limit, canned)
  hasty.config.timeouts.total = 50
  doAssert (await outcome(api.request(GET, base))) == "ok"
  let token = newCancelToken()
  var late, cancelled: seq[Future[string]]
  for _ in 0 ..< 10: cancelled.add outcome(api.request(GET, base, cancel = token))
  for _ in 0 ..< 10: late.add outcome(hasty.request(GET, base))
  await sleep(20)                         # the first one waits for its token
  token.cancel()
  for f in cancelled: doAssert (await f) == "cancelled"
  for f in late: doAssert (await f) == "timeout"
  doAssert timers() == 0, "a wait left its timer behind"
  # What gave up would have been 20 s of debt.
  let unused = newCancelToken()
  doAssert (await outcome(api.request(GET, base, cancel = unused))) == "ok"
  doAssert unused.hooks.len == 0, "a wait left its hook behind"
  # What the middleware leaves of `timeouts.total` bounds the request itself.
  let slow: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    await sleep(700)
    await ctx.next()
  let bounded = withMw(slow)
  bounded.config.timeouts.total = 1000
  bounded.config.retry.limit = 0
  let start = nowMs()
  try:
    discard await bounded.request(GET, base & "/silent")
    doAssert false, "an answer from /silent"
  except CatchableError: discard
  let took = nowMs() - start
  doAssert took >= 900 and took < 1500, "took " & $took      # and not 1700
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
