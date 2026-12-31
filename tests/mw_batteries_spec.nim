## Shared spec for the batteries middleware, written once and instantiated on each native
## backend: test_mw.nim, test_mw_async.nim and test_mw_chronos.nim each import their
## backend + mw module, define `mwBackendName`, then `include` this (the sync one with a
## `waitFor` that does nothing).
## A test added here therefore runs under ALL of them -- in particular chronos's
## gcsafe / strict-raises checks. Not named `t*`/`test_*`, so the runner
## does not try to compile it standalone.

const fresh60 = ("Cache-Control", "max-age=60")

proc withMw(mws: varargs[NaviMiddleware]): Navi =
  var cfg = initNaviConfig()
  cfg.middleware = @mws
  cfg.throwHttpErrors = false
  newNavi(cfg)

proc body(api: Navi, url: string, fields: openArray[(string, string)] = []): string =
  (waitFor api.get(url, headers = initHeaders(fields))).body

proc sinkTo(got: ref string, keepOn = true): auto =
  when mwBackendName == "sync":
    proc(data: string): bool = (got[].add data; keepOn)
  else:
    proc(data: string): Future[bool] {.async.} = (got[].add data; return keepOn)

proc sets(field: string, value: ref string): NaviMiddleware =
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) =
      if value[].len > 0: ctx.req.headers[field] = value[]
      ctx.next()
  else:
    result = proc(ctx: NaviContext) {.async.} =
      if value[].len > 0: ctx.req.headers[field] = value[]
      await ctx.next()

proc asks(api: Navi, url: string, verb, own: HttpVerb, first = true): NaviMiddleware =
  ## Makes a request with `own` around each one with `verb`, before or after it.
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) =
      if first and ctx.req.verb == verb: discard api.request(own, url)
      ctx.next()
      if not first and ctx.req.verb == verb: discard api.request(own, url)
  else:
    result = proc(ctx: NaviContext) {.async.} =
      if first and ctx.req.verb == verb: discard await api.request(own, url)
      await ctx.next()
      if not first and ctx.req.verb == verb: discard await api.request(own, url)

proc twice(): NaviMiddleware =
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) = (ctx.next(); ctx.next())
  else:
    result = proc(ctx: NaviContext) {.async.} = (await ctx.next(); await ctx.next())

proc rescues(body: string): NaviMiddleware =
  ## Answers itself when the request times out.
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) =
      try: ctx.next()
      except TimeoutError: ctx.res = Response(status: 200, body: body)
  else:
    result = proc(ctx: NaviContext) {.async.} =
      try: await ctx.next()
      except TimeoutError: ctx.res = Response(status: 200, body: body)

proc puts(make: proc(req: Request): Request {.gcsafe, raises: [].}): NaviMiddleware =
  ## Sends what `make` returns in the place of the request, and leaves an empty one behind.
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) =
      ctx.req = make(ctx.req)
      ctx.next()
      ctx.req = Request()
  else:
    result = proc(ctx: NaviContext) {.async.} =
      ctx.req = make(ctx.req)
      await ctx.next()
      ctx.req = Request()

proc upper(runs = new int): NaviMiddleware =
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) =
      inc runs[]
      ctx.next()
      ctx.res.body = ctx.res.body.toUpperAscii
  else:
    result = proc(ctx: NaviContext) {.async.} =
      inc runs[]
      await ctx.next()
      ctx.res.body = ctx.res.body.toUpperAscii

proc late(ms: int): NaviMiddleware =
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) = (sleep(ms); ctx.next())
  else:
    result = proc(ctx: NaviContext) {.async.} = (await sleepAsync(ms); await ctx.next())

proc spoil(api: Navi) =
  ## Change every setting that something looks at after a request has begun.
  api.config.auth = digestAuth("v", "p")
  api.config.maxResponseBytes = 1
  api.config.decompress = false
  api.config.maxRedirects = 0
  api.config.retry = RetryPolicy()
  api.config.throwHttpErrors = true
  api.config.timeouts.attempt = 1
  api.config.http = {H2}
  api.config.middleware.setLen 0

proc spoils(): NaviMiddleware =
  when mwBackendName == "sync":
    result = proc(ctx: NaviContext) = (spoil(ctx.client); ctx.next())
  else:
    result = proc(ctx: NaviContext) {.async.} = (spoil(ctx.client); await ctx.next())

const challenge = ("WWW-Authenticate", "Digest realm=\"r\", nonce=\"n\"")

suite "next (" & mwBackendName & ")":
  test "what a middleware changes in the config applies from the next request on (#646)":
    let s = startScript(answer(401, [challenge]), answer(302, [("Location", "/there")]),
                        answer(503, [], "busy"), answer(404, [], "a long body"),
                        answer(200, [], "another"))
    let api = withMw(spoils(), upper())
    api.config.auth = digestAuth("u", "p")
    api.config.retry.maxDelay = 1
    check api.body(s.url) == "A LONG BODY"
    api.config.timeouts.attempt = 0
    api.config.http = {}
    expect ResponseTooLargeError: discard api.body(s.url)
    let heads = s.stop()
    check heads.len == 5
    check "username=\"u\"" in heads[1]

  test "a second call runs the same middleware again":
    let s = startScript(answer(200, [fresh60], "one"))
    let runs = new int
    check withMw(twice(), upper(runs), cache()).body(s.url) == "ONE"      # a hit
    check runs[] == 2
    check s.stop().len == 1

  test "nor does the rate limit let a second call pass":
    let s = startScript(answer(200), answer(200))
    let start = getMonoTime()
    discard withMw(twice(), rateLimit(perSec = 5, burst = 1)).body(s.url)
    check (getMonoTime() - start).inMilliseconds >= 190
    check s.stop().len == 2

  test "a middleware inside of the cache sees the request that is made again":
    let tag = [("Cache-Control", "max-age=0"), ("ETag", "\"1\""), ("Vary", "Cookie")]
    let s = startScript(answer(200, tag, "anonymous"), answer(304, tag),
                        answer(200, [fresh60], "bob"))
    let user = new string
    let api = withMw(cache(), sets("cookie", user), upper())
    check api.body(s.url) == "ANONYMOUS"
    user[] = "sid=bob"
    check api.body(s.url) == "BOB"
    check s.stop().len == 3

  test "a retry is planned with what a middleware left of timeouts.total":
    let busy = answer(503, [("Retry-After", "1")])
    let s = startScript(busy, busy)
    let api = withMw(late(700))
    api.config.timeouts.total = 1500
    api.config.retry.limit = 1
    check (waitFor api.get(s.url)).status == 503          # and not a TimeoutError
    check s.stop().len == 1

suite "cache middleware (" & mwBackendName & ", end to end)":
  test "a fresh response is served from cache without a second request":
    let s = startScript(answer(200, [fresh60], "payload"))
    let api = withMw(cache())
    check api.body(s.url) == "payload"
    check api.body(s.url) == "payload"
    check s.stop().len == 1

  test "a stale response is revalidated, and its fields come from the 304":
    let stale = ("Cache-Control", "max-age=0")
    let s = startScript(answer(200, [stale, ("ETag", "\"1\"")], "payload"),
                        answer(304, [fresh60, ("ETag", "\"1\"")]))
    let api = withMw(cache())
    check api.body(s.url) == "payload"
    let again = waitFor api.get(s.url)
    check (again.status, again.body) == (200, "payload")
    check api.body(s.url) == "payload"            # fresh again
    let heads = s.stop()
    check heads.len == 2
    check "if-none-match: \"1\"" in heads[1].toLowerAscii

  test "a no-store response is not cached":
    let no = ("Cache-Control", "no-store")
    let s = startScript(answer(200, [no], "one"), answer(200, [no], "two"))
    let api = withMw(cache())
    check api.body(s.url) == "one"
    check api.body(s.url) == "two"
    check s.stop().len == 2

  test "a response is not reused for another Host (#543)":
    let s = startScript(answer(200, [fresh60], "a"), answer(200, [fresh60], "b"),
                        answer(302, [("Location", "/other")]), answer(200, [], "other"),
                        answer(200, [fresh60], "new a"))
    let api = withMw(cache())
    check api.body(s.url, {"Host": "a.test"}) == "a"
    check api.body(s.url, {"Host": "b.test"}) == "b"
    check api.body(s.url, {"Host": "A.test"}) == "a"
    check api.body(s.url, {"Host": "a.test", "Cache-Control": "no-cache"}) == "other"
    check api.body(s.url, {"Host": "a.test"}) == "new a"     # the redirect dropped it
    check s.stop().len == 5

  test "a 304 for another user does not confirm the entry (#543)":
    for field in ["cookie", "authorization"]:
      let tag = [("Cache-Control", "max-age=0"), ("ETag", "\"1\""), ("Vary", "Cookie")]
      let s = startScript(answer(200, tag, "anonymous"), answer(304, tag),
                          answer(200, tag, "bob"))
      let user = new string
      let api = withMw(cache(), sets(field, user))
      check api.body(s.url) == "anonymous"
      user[] = "sid=bob"
      check api.body(s.url) == "bob"
      let heads = s.stop()
      check heads.len == 3
      check "if-none-match" notin heads[2].toLowerAscii

  test "a response is not reused for other credentials (#543)":
    let s = startScript(answer(200, [fresh60], "alice"), answer(200, [fresh60], "bob"),
                        answer(200, [fresh60], "nobody"), answer(200, [fresh60], "digest"))
    let store = newCacheStore()
    proc client(auth: Auth): Navi =
      var cfg = initNaviConfig()
      cfg.auth = auth
      cfg.middleware = @[cache(store)]
      newNavi(cfg)
    let alice = client(bearerAuth("ALICE"))
    let nobody = client(Auth(kind: akNone))
    check alice.body(s.url) == "alice"
    check client(bearerAuth("BOB")).body(s.url) == "bob"
    check nobody.body(s.url) == "nobody"
    check client(digestAuth("u", "p")).body(s.url) == "digest"
    check client(digestAuth("u", "p")).body(s.url) == "digest"
    check alice.body(s.url) == "alice"
    check nobody.body(s.url, {"Authorization": "Bearer ALICE"}) == "alice"
    check s.stop().len == 4

  test "the caller's digest credentials count, not the answer to a challenge (#543)":
    let ask = answer(401, [("WWW-Authenticate", "Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")])
    let s = startScript(ask, answer(200, [fresh60], "u"), ask, answer(200, [fresh60], "v"),
                        answer(302, [("Location", "/b")]), ask, answer(200, [fresh60], "b"),
                        ask, answer(200, [fresh60], "b for u"))
    let store = newCacheStore()
    proc client(user: string): Navi =
      result = withMw(cache(store))
      result.config.auth = digestAuth(user, "p")
    for _ in 0 ..< 2:
      check client("u").body(s.url) == "u"
      check client("v").body(s.url) == "v"
    check client("u").body(s.url("/a")) == "b"        # redirected, so it is not stored
    for _ in 0 ..< 2: check client("u").body(s.url("/b")) == "b for u"
    check s.stop().len == 9

  test "credentials that an inner middleware sets are not lost on the cache (#543)":
    let s = startScript(answer(200, [fresh60], "alice"), answer(200, [fresh60], "bob"))
    let store = newCacheStore()
    check withMw(cache(store), bearer("ALICE")).body(s.url) == "alice"
    check withMw(cache(store), bearer("BOB")).body(s.url) == "bob"
    check s.stop().len == 2

  test "Vary: Cookie sees the cookies of the jar (#543)":
    let vary = ("Vary", "Cookie")
    let s = startScript(answer(200, [fresh60, vary], "anonymous"),
                        answer(200, [("Set-Cookie", "sid=1; Path=/")], "login"),
                        answer(200, [fresh60, vary], "private"))
    let api = withMw(cache())
    check api.body(s.url) == "anonymous"
    check api.body(s.url) == "anonymous"
    check api.body(s.url("/login")) == "login"
    check api.body(s.url) == "private"
    check api.body(s.url) == "private"
    check s.stop().len == 3

  test "the answer of a redirect's target is not stored for the URL (#544)":
    let s = startScript(answer(302, [("Location", "/b"), ("Cache-Control", "no-store")]),
                        answer(200, [fresh60], "b"), answer(200, [fresh60], "a"))
    let api = withMw(cache())
    check api.body(s.url("/a")) == "b"
    check api.body(s.url("/a")) == "a"
    check api.body(s.url("/a")) == "a"
    check s.stop().len == 3

  test "a 304 of a redirect's target does not confirm the entry (#544)":
    let etag = ("ETag", "\"1\"")
    let s = startScript(answer(200, [etag], "a"),
                        answer(302, [("Location", "/b")]), answer(304, [etag]),
                        answer(302, [("Location", "/b")]), answer(200, [etag], "b"))
    let api = withMw(cache())
    check api.body(s.url("/a")) == "a"
    check api.body(s.url("/a")) == "b"
    let heads = s.stop()
    check heads.len == 5
    check "if-none-match" in heads[1].toLowerAscii
    check "if-none-match" notin heads[3].toLowerAscii

  test "a request with a body is not answered from the cache":
    let s = startScript(answer(200, [fresh60], "one"), answer(200, [fresh60], "two"))
    let api = withMw(cache())
    check (waitFor api.request(GET, s.url, body = "q=1")).body == "one"
    check (waitFor api.request(GET, s.url, body = "q=2")).body == "two"
    check s.stop().len == 2

  test "a response that went to a sink is not stored, and a hit goes to the sink (#588)":
    let etag = ("ETag", "\"1\"")
    let s = startScript(answer(200, [fresh60], "one"), answer(200, [fresh60, etag], "two"),
                        answer(304), answer(200, [fresh60], "stop"),
                        answer(200, [fresh60], "last"))
    let api = withMw(cache())
    let got = new string
    proc viaSink(keepOn = true, fields = initHeaders()): Response =
      got[] = ""
      waitFor api.request(GET, s.url, fields, "", sinkTo(got, keepOn))
    let again = {"Cache-Control": "no-cache"}.initHeaders
    check viaSink().body == ""
    check got[] == "one"
    check api.body(s.url) == "two"
    let hit = viaSink()
    check (hit.body, hit.bodyTruncated, got[]) == ("", false, "two")
    check viaSink(keepOn = false).bodyTruncated
    check viaSink(fields = again).status == 200                       # after a 304
    check got[] == "two"
    check viaSink(keepOn = false, fields = again).bodyTruncated       # the entry is gone
    check got[] == "stop"
    check api.body(s.url) == "last"
    check s.stop().len == 5

  test "a successful unsafe request drops what is stored for its URL (#546)":
    for verb in [PUT, POST, PATCH, DELETE]:
      let s = startScript(answer(200, [fresh60], "v1"), answer(204),
                          answer(200, [fresh60], "v2"), answer(409))
      let api = withMw(cache())
      check api.body(s.url) == "v1"
      check (waitFor api.request(verb, s.url)).status == 204
      check api.body(s.url) == "v2"
      check (waitFor api.request(verb, s.url)).status == 409      # changed nothing
      check api.body(s.url) == "v2"
      check s.stop().len == 4

  test "an unsafe request that is redirected drops both URLs (#546)":
    let s = startScript(answer(200, [fresh60], "a1"), answer(200, [fresh60], "b1"),
                        answer(303, [("Location", "/b")]), answer(200, [fresh60], "seen"),
                        answer(200, [fresh60], "a2"), answer(200, [fresh60], "b2"))
    let api = withMw(cache())
    check api.body(s.url("/a")) == "a1"
    check api.body(s.url("/b")) == "b1"
    check (waitFor api.post(s.url("/a"))).body == "seen"
    check api.body(s.url("/a")) == "a2"
    check api.body(s.url("/b")) == "b2"
    check s.stop().len == 6

  test "an unsafe request drops every URL it went to, whatever the end (#546)":
    for last in [answer(409), ""]:                  # "" closes without an answer
      let s = startScript(answer(200, [fresh60], "a1"), answer(200, [fresh60], "m1"),
                          answer(200, [fresh60], "b1"),
                          answer(307, [("Location", "/m")]), answer(307, [("Location", "/b")]),
                          last,
                          answer(200, [fresh60], "a2"), answer(200, [fresh60], "m2"),
                          answer(200, [fresh60], "b2"))
      let api = withMw(cache())
      api.config.retry.limit = 0
      for path in ["/a", "/m", "/b"]: discard api.body(s.url(path))
      if last.len > 0: check (waitFor api.put(s.url("/a"), "x")).status == 409
      else:
        expect CatchableError: discard waitFor api.put(s.url("/a"), "x")
      for (path, body) in {"/a": "a2", "/m": "m2", "/b": "b2"}:
        check api.body(s.url(path)) == body
      check s.stop().len == 9

  test "an unsafe request drops what its Location names (#546)":
    let s = startScript(answer(200, [fresh60], "old"), answer(201, [("Location", "/item")]),
                        answer(200, [fresh60], "new"))
    let api = withMw(cache())
    check api.body(s.url("/item")) == "old"
    check (waitFor api.post(s.url("/list"), "x")).status == 201
    check api.body(s.url("/item")) == "new"
    check s.stop().len == 3

  test "a response that a change overtook is not stored (#546)":
    let s = startScript(answer(204), answer(200, [fresh60], "older"),
                        answer(204), answer(200, [fresh60], "newer"))
    let store = newCacheStore()
    let writer = withMw(cache(store))
    let api = withMw(cache(store), writer.asks(s.url, GET, PUT))
    check api.body(s.url) == "older"
    check api.body(s.url) == "newer"
    check s.stop().len == 4

  test "the error of a middleware's own request is not the answer":
    let other = startScript(answer(404, [fresh60], "not yours"), answer(404), answer(404))
    let s = startScript(answer(200, [fresh60], "v1"), answer(204),
                        answer(200, [fresh60], "v2"))
    let throwing = newNavi()
    let store = newCacheStore()
    let api = withMw(cache(store), throwing.asks(other.url, GET, GET))
    expect HttpError: discard waitFor api.get(s.url)
    let audited = withMw(cache(store), throwing.asks(other.url, PUT, GET, first = false))
    check audited.body(s.url) == "v1"             # and not "not yours"
    expect HttpError: discard waitFor audited.put(s.url, "x")
    check audited.body(s.url) == "v2"             # the PUT itself had succeeded
    check s.stop().len == 3
    check other.stop().len == 2

  test "maxResponseBytes holds for a stored response":
    let etag = ("ETag", "\"1\"")
    let s = startScript(answer(200, [fresh60, etag], "payload"), answer(304))
    let store = newCacheStore()
    check withMw(cache(store)).body(s.url) == "payload"
    let strict = withMw(cache(store))
    strict.config.maxResponseBytes = 3
    for fields in [initHeaders(), {"Cache-Control": "no-cache"}.initHeaders]:
      expect ResponseTooLargeError: discard waitFor strict.get(s.url, fields)
    check s.stop().len == 2

  test "a sink that stops on a body given in one call truncates it (#588)":
    let s = startScript(answer(503, [], "busy"))
    let api = withMw()
    api.config.retry.limit = 0
    let got = new string
    let res = waitFor api.request(GET, s.url, initHeaders(), "", sinkTo(got, false))
    check (res.status, res.body, res.bodyTruncated, got[]) == (503, "", true, "busy")
    discard s.stop()

  test "Cache-Control: no-cache and only-if-cached on the request (#546)":
    let s = startScript(answer(200, [fresh60, ("ETag", "\"1\"")], "v1"), answer(304),
                        answer(200, [fresh60], "v2"))
    let api = withMw(cache())
    check (waitFor api.get(s.url, {"Cache-Control": "only-if-cached"}.initHeaders)).status == 504
    check api.body(s.url) == "v1"
    check api.body(s.url, {"Cache-Control": "no-cache"}) == "v1"
    check api.body(s.url, {"Cache-Control": "no-cache"}) == "v2"
    check api.body(s.url, {"Cache-Control": "only-if-cached"}) == "v2"
    let heads = s.stop()
    check heads.len == 3
    check "if-none-match" in heads[1].toLowerAscii
    api.config.throwHttpErrors = true
    expect HttpError:
      discard waitFor api.get("http://mw.test/", {"Cache-Control": "only-if-cached"}.initHeaders)

  test "a new error answer replaces the stored one, and throws from the store too":
    let s = startScript(answer(200, [fresh60], "v1"), answer(410, [fresh60], "gone"))
    let api = withMw(cache())
    api.config.throwHttpErrors = true
    check api.body(s.url) == "v1"
    for fields in [{"Cache-Control": "no-cache"}.initHeaders, initHeaders()]:
      expect HttpError: discard waitFor api.get(s.url, fields)
    check s.stop().len == 2

suite "a request that a middleware puts in the place of its own (" & mwBackendName & ")":
  proc built(req: Request): Request {.gcsafe, raises: [].} =
    Request(verb: req.verb, url: req.url, headers: initHeaders({"x-made": "here"}))

  test "one that it has built":
    # What `newNavi` made of the config applies all the same: redirects, digest, retries.
    let s = startScript(answer(503), answer(401, [challenge]),
                        answer(302, [("Location", "/there")]), answer(200, [fresh60], "ok"))
    let api = withMw(cache(), rateLimit(100), puts(built), concurrencyLimit(1))
    api.config.auth = digestAuth("u", "p")
    api.config.retry.maxDelay = 1
    check api.body(s.url) == "ok"
    let heads = s.stop()
    check heads.len == 4
    for head in heads: check "x-made: here" in head.toLowerAscii
    check "username=\"u\"" in heads[2]

  test "one from a call of another client":
    var kept: Request
    let first = startScript(answer(200, [], "first"))
    let other = withMw(puts(proc(req: Request): Request {.gcsafe, raises: [].} =
      {.cast(gcsafe).}: kept = req
      req))
    other.config.maxResponseBytes = 10
    check other.body(first.url) == "first"
    discard first.stop()
    let s = startScript(answer(200, [], "more than ten bytes"))
    let api = withMw(puts(proc(req: Request): Request {.gcsafe, raises: [].} =
      {.cast(gcsafe).}: result = kept
      result.url = req.url))
    check api.body(s.url) == "more than ten bytes"
    discard s.stop()

  when mwBackendName == "sync":
    test "one that it has built, in parallel()":
      let s = startScript(answer(200, [], "a"), answer(200, [], "b"))
      let got = waitFor withMw(puts(built)).parallel(@[s.url, s.url])
      check got.len == 2 and got[0].body == "a" and got[1].body == "b"
      discard s.stop()
  else:
    test "one that it has built, for a body that can be produced only once":
      let s = startScript(answer(503), answer(200, [], "sent again without its body"))
      let api = withMw(puts(built))
      api.config.retry.methods = {PUT}
      var left = 1
      let producer = proc(): Future[string] {.async.} =
        if left == 0: return ""
        dec left
        return "body"
      let res = waitFor api.request(PUT, s.url, body = AsyncBodyProducer(producer))
      check res.status == 503
      check s.stop().len == 1

when mwBackendName != "sync":
  suite "a config that changes while a request is under way (" & mwBackendName & ", #646)":
    proc script(): ScriptSrv =
      startScript(answer(401, [challenge]), answer(302, [("Location", "/there")]),
                  answer(200, [], "a long body"))
    proc live(): Navi =
      result = withMw()
      result.config.auth = digestAuth("u", "p")

    test "request()":
      let s = script()
      let api = live()
      let res = api.get(s.url)
      spoil(api)
      check (waitFor res).body == "a long body"
      check "username=\"u\"" in s.stop()[1]

    test "stream(), and its body":
      proc run(api: Navi, url: string): Future[string] {.async.} =
        let opening = api.stream(GET, url)
        spoil(api)
        let res = await opening
        while true:
          let chunk = await res.readChunk()
          if chunk.len == 0: return
          result.add chunk
      let s = script()
      check waitFor(run(live(), s.url)) == "a long body"
      check "username=\"u\"" in s.stop()[1]

suite mwBackendName & " factory instantiation":
  test "every factory builds a NaviMiddleware":
    var cfg = initNaviConfig()
    cfg.middleware = @[
      cache(), rateLimit(10), concurrencyLimit(4),
      bearer("t"), basic("u", "p")]
    check cfg.middleware.len == 5

  test "a middleware's answer for an attempt that timed out reaches the sink":
    let (deaf, url) = deafServer()
    let api = withMw(rescues("stale"))
    api.config.retry.limit = 0
    api.config.timeouts.attempt = 150
    let got = new string
    let res = waitFor api.request(GET, url, initHeaders(), "", sinkTo(got))
    check (res.status, res.body, got[]) == (200, "", "stale")
    deaf.close()
