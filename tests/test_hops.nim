## Deadlines across the requests of one call, on the sync client: hops_spec.nim, and
## parallel(), which only this client has.
import unittest
import std/[monotimes, times, options, strutils, atomics]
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
    let other = startHops()
    let api = newApi(attempt = 1000)
    let r = api.parallel([origin & "/to-slow/200", other & "/slow/300", other & "/slow/300",
                          other & "/slow/300"])
    for i in 0 .. 3: check r[i].status == 200
    api.close()

  test "a retry sends the cookies that the answer before it has set":
    let api = newApi(limit = 1)
    discard api.get(origin & "/old-cookie")
    check api.parallel([origin & "/busy-cookie"])[0].body == "n=1"
    api.close()
