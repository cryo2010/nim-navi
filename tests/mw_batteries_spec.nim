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

  test "every factory builds a NaviMiddleware":
    var cfg = initNaviConfig()
    cfg.middleware = @[
      cache(), rateLimit(10), concurrencyLimit(4),
      bearer("t"), basic("u", "p")]
    check cfg.middleware.len == 5
