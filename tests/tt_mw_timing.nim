## Deterministic timing validation of the rateLimit and concurrency middleware,
## using checkmate's time travel: inside a `controlTime` block the async `sleepAsync`
## is instant but the virtual clock advances, so we can assert real pacing and
## in-flight caps in milliseconds without wall-clock flakiness or slow tests.
##
## The tests short-circuit with a canned-response middleware, so no server or
## socket is involved -- only the middleware chain and the (virtual) clock. Under
## a plain `nimble test` (no checkmate overlay) a `controlTime` block runs with
## real clocks and `timeTravelActive()` is false, so the tests skip themselves;
## the checkmate CI step runs them for real. Run with: `checkmate tt_mw_timing`.

import std/[unittest, times]
import navi/asyncdispatch
import navi/asyncdispatch/mw
from navi/core/response as navi_errors import nil
import checkmate                     # controlTime / timeTravelActive

# Reply immediately without calling `next`, so nothing goes over the wire.
proc canned(status: int): NaviMiddleware =
  result = proc(ctx: NaviContext): Future[void] {.async.} =
    ctx.res = initResponse(status, "OK", "HTTP/1.1", initHeaders(), "ok")

# Simulate `workMs` of in-flight work and record the peak simultaneous count.
proc workSim(peak, cur: ref int, workMs: int): NaviMiddleware =
  result = proc(ctx: NaviContext): Future[void] {.async.} =
    inc cur[]
    if cur[] > peak[]: peak[] = cur[]
    await sleepAsync(workMs)              # virtual inside a controlTime block
    dec cur[]
    await ctx.next()

proc fireN(api: Navi, n: int): Future[void] {.async.} =
  var futs: seq[Future[Response]]
  for _ in 0 ..< n: futs.add api.get("http://mw.test/")
  for f in futs: discard await f

suite "rateLimit pacing (time travel)":
  test "five requests at 10/s (burst 1) span ~400ms of virtual time":
    controlTime:
      if not timeTravelActive():
        skip()                      # plain nimble test: no overlay, real clocks
      else:
        var cfg = initNaviConfig()
        cfg.middleware = @[rateLimit(perSec = 10, burst = 1), canned(200)]
        let api = newNavi(cfg)
        let t0 = epochTime()
        waitFor fireN(api, 5)        # 1 immediate, then 4 paced at 100ms each
        let elapsed = epochTime() - t0
        check elapsed >= 0.39 and elapsed <= 0.42

  test "requests go in order, and those that give up take no token (#547)":
    controlTime:
      if not timeTravelActive():
        skip()
      else:
        let served = new seq[(string, int)]        # path, ms since the start
        let t0 = epochTime()
        let note = NaviMiddleware(proc(ctx: NaviContext): Future[void] {.async.} =
          served[].add (ctx.req.url.path, int((epochTime() - t0) * 1000 + 0.5))
          await ctx.next())
        let limit = rateLimit(perSec = 10, burst = 1)
        proc client(total: int): Navi =
          var cfg = initNaviConfig()
          cfg.middleware = @[limit, note, canned(200)]
          cfg.timeouts.total = total
          newNavi(cfg)
        let (patient, hasty) = (client(0), client(50))
        proc run() {.async.} =
          var futs: seq[Future[Response]]
          let token = newCancelToken()
          for i in 0 ..< 4:
            if i == 1: futs.add patient.get("http://mw.test/cancelled", cancel = token)
            futs.add patient.get("http://mw.test/" & $i)
            futs.add hasty.get("http://mw.test/late")
          token.cancel()             # while it waits for the next token
          var late, cancelled = 0
          for f in futs:
            try: discard await f
            except navi_errors.TimeoutError: inc late
            except RequestCancelledError: inc cancelled
          doAssert (late, cancelled) == (4, 1)
        waitFor run()
        check served[].len == 4
        for i, (path, ms) in served[]:
          check path == "/" & $i
          check ms in i * 100 .. i * 100 + 5

  test "an unlimited rate adds no delay":
    controlTime:
      if not timeTravelActive():
        skip()
      else:
        var cfg = initNaviConfig()
        cfg.middleware = @[rateLimit(perSec = 0), canned(200)]
        let api = newNavi(cfg)
        let t0 = epochTime()
        waitFor fireN(api, 20)
        check epochTime() - t0 < 0.01

suite "concurrency cap (time travel)":
  test "at most `max` requests are in flight at once":
    controlTime:
      if not timeTravelActive():
        skip()
      else:
        let peak = new(int)
        let cur = new(int)
        var cfg = initNaviConfig()
        cfg.middleware = @[concurrencyLimit(2), workSim(peak, cur, 50), canned(200)]
        let api = newNavi(cfg)
        let t0 = epochTime()
        waitFor fireN(api, 6)
        check peak[] == 2            # never more than 2 simultaneously past the gate
        # 6 requests in waves of 2, each 50ms of work -> ~150ms of virtual time
        check (epochTime() - t0) >= 0.145 and (epochTime() - t0) <= 0.16
