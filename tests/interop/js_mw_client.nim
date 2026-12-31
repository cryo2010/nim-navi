## navi/js included middleware, run under Node (see js_mw.sh): what `mw.cache` needs to
## know about the sending comes from `fetch` here, and `mw.rateLimit` has to end its own
## wait, since no guard around the request does.

import std/[importutils, strutils]
import navi/js
import navi/js/mw
from navi/private/mw/httpcache import len

privateAccess(CancelToken)
privateAccess(Navi)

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

proc newBrowser(mw: NaviMiddleware): Navi =
  ## A client that takes the runtime for a browser, which does not let a script set cookies.
  {.emit: "const real = globalThis.Request; globalThis.Request = function () { return {headers: new Headers()}; };".}
  result = withMw(mw)
  {.emit: "globalThis.Request = real;".}
  doAssert result.jar.isNil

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
  let guest = withMw(cache())
  let welcome = await guest.get("/vary-cookie?set")        # sent without the cookie it sets
  doAssert (await guest.get("/vary-cookie?set")) != welcome
  # In a browser nobody can tell which cookies were sent.
  let browser = newBrowser(cache())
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

proc sent(): Future[int] {.async.} =
  ## How many requests the server has seen.
  return parseInt((await newNavi().request(GET, base & "/count")).body)

proc cacheKnowsTheHops() {.async.} =
  # navi follows redirects itself here; in a browser `fetch` does, and tells the last URL.
  for browser in [false, true]:
    let store = newCacheStore()
    let api = if browser: newBrowser(cache(store)) else: withMw(cache(store))
    for path in ["/moved", "/away"]:
      let first = await api.get(path, "authorization", "Bearer A")
      doAssert first.startsWith("/one "), first
      doAssert store.len == 0, path & ": the answer of its target was stored"
      doAssert (await api.get(path, "authorization", "Bearer A")) != first, path
    # What a target answers when it is asked itself is stored, for that URL.
    let own = await api.get("/one?moved")
    doAssert (await api.get("/one?moved")) == own and store.len == 1
    doAssert (await api.get("/moved")) != own
    # An unsafe request changes what the hops stand for as well.
    let moved = await api.get("/one?moved")
    discard await api.request(POST, base & "/moved", body = "x")
    doAssert (await api.get("/one?moved")) != moved, "stale after a POST that was redirected"
  let api = withMw(cache())
  let plain = await api.get("/one")
  let other = await api.get("/one", "host", "b.test")
  doAssert other != plain, "a hit for another Host"
  doAssert (await api.get("/one", "host", "b.test")) == other
  doAssert (await api.get("/one")) == plain
  # The key is the URL that is sent, however the caller writes it.
  let odd = await api.get("/a b/../\xC3\xA9")
  doAssert (await api.get("/a b/../\xC3\xA9")) == odd
  doAssert (await api.get("/%C3%A9")) == odd
  echo "OK: mw.cache with redirects"

proc cacheWithDigest() {.async.} =
  let store = newCacheStore()
  proc user(name: string): Navi =
    result = withMw(cache(store))
    result.config.auth = digestAuth(name, "pass")
  let alice = user("alice")
  let mine = await alice.get("/digest")
  doAssert mine.startsWith("alice ")
  let before = await sent()
  doAssert (await alice.get("/digest")) == mine and (await sent()) == before
  doAssert (await user("bob").get("/digest")).startsWith("bob ")
  doAssert (await alice.get("/digest")) == mine
  let wrong = withMw(cache(store))
  wrong.config.auth = digestAuth("alice", "no")
  doAssert (await wrong.request(GET, base & "/digest")).status == 401
  doAssert (await withMw(cache(store)).request(GET, base & "/digest")).status == 401
  # The caller's own header names other credentials than the config.
  let own = await alice.request(GET, base & "/digest", headers =
    {"authorization": "Bearer x"}.initHeaders)
  doAssert own.status == 401
  echo "OK: mw.cache with digest"

proc outcome(f: Future[Response]): Future[string] {.async.} =
  try:
    discard await f
    return "ok"
  except TimeoutError: return "timeout"
  except RequestCancelledError: return "cancelled"
  except ClientClosedError: return "closed"
  except ResponseTooLargeError: return "too large"

proc nowMs(): float {.importjs: "performance.now()".}
proc sleep(ms: int): Future[void] {.importjs: "(new Promise(r => setTimeout(r, #)))".}
proc timers(): int {.importjs:
  "(process.getActiveResourcesInfo().filter(x => x === 'Timeout').length)".}

proc nextWorks() {.async.} =
  # A second `next` runs the same middleware again.
  var runs = 0
  let twice: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    await ctx.next()
    await ctx.next()
  let count: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    inc runs
    await ctx.next()
  let api = withMw(twice, count, cache())
  let one = await api.get("/twice")
  doAssert runs == 2, "runs: " & $runs
  doAssert (await api.get("/twice")) == one, "the second next went past the cache"
  let start = nowMs()
  discard await withMw(twice, rateLimit(perSec = 5, burst = 1)).get("/one")
  doAssert nowMs() - start >= 190, "the second next went past the limit"
  # A PUT that the caller gives up drops the entry at once, though it goes on.
  for byToken in [true, false]:
    let store = newCacheStore()
    let audit: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
      await ctx.next()
      if ctx.req.verb == PUT: await sleep(1500)
    let reader = withMw(cache(store))
    let writer = withMw(cache(store), audit)
    writer.config.timeouts.total = 500
    let old = await reader.get("/item")
    doAssert (await reader.get("/item")) == old
    let token = newCancelToken()
    let put = outcome(writer.request(PUT, base & "/item", body = "x", cancel = token))
    if byToken:
      await sleep(200)
      token.cancel()
    doAssert (await put) == (if byToken: "cancelled" else: "timeout")
    doAssert (await reader.get("/item")) != old, "the entry outlived the PUT"
  echo "OK: next"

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
  # `close` ends a wait like a token does, and a cache in front lets both through.
  for (cached, byToken) in [(false, false), (true, false), (true, true)]:
    let limit = rateLimit(perSec = 0.01, burst = 1)
    let api = if cached: withMw(cache(), limit, canned) else: withMw(limit, canned)
    let token = newCancelToken()
    var waiting: seq[Future[string]]
    doAssert (await outcome(api.request(GET, base))) == "ok"
    for _ in 0 ..< 3: waiting.add outcome(api.request(GET, base, cancel = token))
    await sleep(20)
    if byToken: token.cancel() else: api.close()
    for f in waiting: doAssert (await f) == (if byToken: "cancelled" else: "closed")
    doAssert timers() == 0 and token.hooks.len == 0
  # The cache keeps nothing of a request that was given up.
  let store = newCacheStore()
  let hurried = withMw(cache(store))
  hurried.config.timeouts.total = 100
  doAssert (await outcome(hurried.request(GET, base & "/silent"))) == "timeout"
  let quit = newCancelToken()
  let pending = outcome(withMw(cache(store)).request(GET, base & "/silent", cancel = quit))
  await sleep(50)
  quit.cancel()
  doAssert (await pending) == "cancelled" and store.len == 0
  # A token that comes too late is not waited for.
  let tooSlow = withMw(rateLimit(perSec = 0.1, burst = 1), canned)
  tooSlow.config.timeouts.total = 3000
  let begun = nowMs()
  doAssert (await outcome(tooSlow.request(GET, base))) == "ok"
  doAssert (await outcome(tooSlow.request(GET, base))) == "timeout"
  doAssert nowMs() - begun < 1500, "it waited for a token that comes too late"
  # What the middleware leaves of `timeouts.total` bounds the request itself.
  let slow: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    await sleep(700)
    await ctx.next()
  let bounded = withMw(slow)
  bounded.config.timeouts.total = 1000
  let start = nowMs()
  doAssert (await outcome(bounded.request(GET, base & "/silent"))) == "timeout"
  let took = nowMs() - start
  doAssert took >= 900 and took < 1500, "took " & $took      # and not 1700
  echo "OK: mw.rateLimit"

proc configChanges() {.async.} =
  ## A change of the config applies from the next request on (#646).
  proc spoil(api: Navi) =
    api.config.auth = digestAuth("eve", "pass")
    api.config.maxResponseBytes = 1
    api.config.maxRedirects = 0
    api.config.retry = RetryPolicy()
    api.config.middleware.setLen 0
  proc live(): Navi =
    let spoils: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
      spoil(ctx.client)
      await ctx.next()
      ctx.res.body.add "!"
    result = withMw(spoils)
    result.config.auth = digestAuth("alice", "pass")
  let mine = await live().get("/digest?live")
  doAssert mine.startsWith("alice ") and mine.endsWith("!"), mine
  let api = live()
  doAssert (await api.get("/redirect")).startsWith("/one ")
  doAssert (await outcome(api.request(GET, base & "/one"))) == "too large"
  # While a producer is drained, before anything is sent.
  let slow = live()
  let producer = proc(): Future[string] {.async.} =
    spoil(slow)
    return ""
  let posted = await slow.request(POST, base & "/one", body = producer)
  doAssert posted.body.startsWith("/one ") and posted.body.endsWith("!"), posted.body
  echo "OK: a config that changes while a request is under way"

proc ownRequest() {.async.} =
  ## A middleware puts a request that it has built in the place of the one it was given.
  let puts: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    ctx.req = Request(verb: ctx.req.verb, url: ctx.req.url, headers: initHeaders())
    await ctx.next()
    ctx.req = Request()
  let api = withMw(cache(), puts)
  api.config.auth = digestAuth("alice", "pass")
  let answered = await api.get("/digest?own")
  doAssert answered.startsWith("alice "), answered
  let redirected = await api.get("/redirect")
  doAssert redirected.startsWith("/one "), redirected
  echo "OK: a request that a middleware has built"

proc failed() {.importjs: "(process.exitCode = 1)".}

proc main() {.async.} =
  try:
    await cacheWorks()
    await cacheKnowsTheHops()
    await cacheWithDigest()
    await rateLimitWorks()
    await nextWorks()
    await configChanges()
    await ownRequest()
    echo "all checks passed"
  except CatchableError, AssertionDefect:     # node prints a Nim exception as "#<Object>"
    echo getCurrentExceptionMsg()
    failed()

discard main()
