## Deadlines across the requests of one call, on the sync client: hops_spec.nim, and
## parallel(), which only this client has.
import unittest
import std/[monotimes, times, options, os, strutils, atomics]
import navi
from navi/core/cookies import newCookieJar
import ./support_hops

const hopsBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body

proc asking(ctx: NaviContext) =
  for _ in 0 .. 4:
    try: ctx.next()
    except TimeoutError: discard
  ctx.next()

include ./hops_spec

suite "one deadline for all requests of a batch (#533)":
  for (total, attempt) in [(600, 0), (0, 600)]:
    test "parallel(): redirect hops share it, total " & $total & ", attempt " & $attempt:
      let api = newApi(total, attempt)
      timesOut(600, 3): discard api.parallel([origin & "/hop/0"])
      api.close()

  test "each retry of a batch gets a new timeouts.attempt":
    let api = newApi(attempt = 400, limit = 1)
    timesOut(800, 4): discard api.parallel([origin & "/hop/0"])
    api.close()

  test "parallel() with middleware shares one timeouts.total":
    var cfg = initNaviConfig()
    cfg.timeouts.total = 600
    cfg.retry.limit = 0
    cfg.middleware.add asking
    let api = newNavi(cfg)
    timesOut(600, 4): discard api.parallel([origin & "/hop/0", origin & "/hop/0"])
    api.close()

  test "parallel() with noReplay sends a request once (#538)":
    let api = newApi(limit = 2)
    api.config.retry.noReplay = true
    hits.store(0)
    expect IOError: discard api.parallel([origin & "/close"])
    check hits.load == 1
    api.close()

  test "the time that other origins take does not count for timeouts.attempt":
    # 1.2 s in all, and 600 ms for each. The redirect waits for the other origin.
    let api = newApi(attempt = 1000)
    for r in api.parallel([origin & "/to-slow/600", startHops() & "/slow/600"]):
      check r.status == 200
    api.close()

  test "a retry after a status gets a new timeouts.attempt":
    let api = newApi(attempt = 1000, limit = 1)
    check api.parallel([origin & "/busy/600"])[0].status == 503
    api.close()

  test "a new attempt does not get what is left of another's":
    # The second round has a redirect with 400 ms left and a retry that takes 600.
    let api = newApi(attempt = 1000, limit = 1)
    for r in api.parallel([origin & "/slow-to-ok/600", origin & "/busy-cookie/600"]):
      check r.status == 200
    api.close()

  test "with middleware, one request after another uses up timeouts.total":
    var cfg = initNaviConfig()
    cfg.timeouts.total = 1000
    cfg.middleware.add proc(ctx: NaviContext) = ctx.next()
    let api = newNavi(cfg)
    timesOut(1000, 2):
      discard api.parallel([origin & "/slow/700", origin & "/slow/700"])
    api.close()

  test "a retry sends the cookies that the answer before it has set":
    let api = newApi(limit = 1)
    discard api.get(origin & "/old-cookie")
    check api.parallel([origin & "/busy-cookie"])[0].body == "n=1"
    api.close()

  test "but a Cookie header of the config stays":
    var cfg = initNaviConfig()
    cfg.headers["cookie"] = "mine=1"
    cfg.retry.limit = 1
    let api = newNavi(cfg)
    let r = api.parallel([origin & "/busy-cookie"])[0]
    check r.status == 503 and r.body == "mine=1"
    api.close()

suite "what the sync client does without a guard":
  test "the answer to a digest challenge gets the rest of timeouts.attempt":
    let api = newApi(attempt = 1000)
    api.config.auth = digestAuth("u", "p")
    timesOut(1000, 2, (discard api.get(origin & "/auth-hang")), lateMs = 600)
    api.close()

  test "a body that a middleware makes gets the rest of timeouts.total":
    var cfg = initNaviConfig()
    cfg.timeouts.total = 1000
    cfg.middleware.add proc(ctx: NaviContext) =
      sleep(800)
      ctx.req.bodyStream = proc(): string =
        sleep(20)
        "x"
      ctx.req.hasStreamedBody = true
      ctx.next()
    let api = newNavi(cfg)
    timesOut(1000, 1, (discard api.post(origin & "/silent")), lateMs = 600)
    api.close()
