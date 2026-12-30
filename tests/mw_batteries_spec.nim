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

  test "every factory builds a NaviMiddleware":
    var cfg = initNaviConfig()
    cfg.middleware = @[
      cache(), rateLimit(10), concurrencyLimit(4),
      bearer("t"), basic("u", "p")]
    check cfg.middleware.len == 5
