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

suite "cache middleware (" & mwBackendName & ", end to end)":
  test "a fresh response is served from cache without a second request":
    let s = startScript(answer(200, [fresh60], "payload"))
    let api = withMw(cache())
    check api.body(s.url) == "payload"
    check api.body(s.url) == "payload"
    check s.stop().len == 1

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

suite mwBackendName & " factory instantiation":
  test "every factory builds a NaviMiddleware":
    var cfg = initNaviConfig()
    cfg.middleware = @[
      cache(), rateLimit(10), concurrencyLimit(4),
      bearer("t"), basic("u", "p")]
    check cfg.middleware.len == 5
