## Shared spec for the waits in `rateLimit` and `concurrencyLimit` on the async native
## backends, `include`d by test_mw_async.nim and test_mw_chronos.nim.

proc canned(ran = new seq[string]): NaviMiddleware =
  ## Notes the path of each request that gets this far.
  result = proc(ctx: NaviContext): Future[void] {.async.} =
    ran[].add ctx.req.url.path
    ctx.res = initResponse(200, "OK", "HTTP/1.1", initHeaders(), "ok")

proc held(gate: Future[void], running, peak: ref int): NaviMiddleware =
  ## Stays in the request until `gate`, unless the URL says otherwise.
  result = proc(ctx: NaviContext): Future[void] {.async.} =
    inc running[]
    peak[] = max(peak[], running[])
    try:
      if ctx.req.url.path == "/held": await gate
    finally: dec running[]
    await ctx.next()

proc slow(running, peak: ref int): NaviMiddleware =
  result = proc(ctx: NaviContext): Future[void] {.async.} =
    inc running[]
    peak[] = max(peak[], running[])
    await sleepAsync(5)
    dec running[]
    await ctx.next()

proc outcome(f: Future[Response]): Future[string] {.async.} =
  try:
    discard await f
    return "ok"
  except navi_errors.TimeoutError: return "timeout"
  except RequestCancelledError: return "cancelled"

proc leaving(left: ref int): NaviMiddleware =
  ## Counts the requests that are done with the middleware after this one.
  result = proc(ctx: NaviContext): Future[void] {.async.} =
    try: await ctx.next()
    finally: inc left[]

proc settled(fs: seq[Future[string]]): Future[seq[string]] {.async.} =
  var all: seq[string]
  for f in fs: all.add await f
  return all

suite "waiting middleware (" & mwBackendName & ")":
  # The checks are outside the async procs: chronos does not take what they may raise.
  test "requests that time out in rateLimit use up nothing (#547)":
    proc run(): Future[seq[string]] {.async.} =
      let api = withMw(rateLimit(perSec = 1, burst = 1), canned())
      var all = @[await outcome(api.get("http://mw.test/"))]
      api.config.timeouts.total = 50
      var given: seq[Future[string]]
      for _ in 0 ..< 20: given.add outcome(api.get("http://mw.test/"))
      all.add await settled(given)
      # They would have been 20 seconds of debt.
      api.config.timeouts.total = 10_000
      all.add await outcome(api.get("http://mw.test/"))
      return all
    check waitFor(run()) == @["ok"] & sequtils.repeat("timeout", 20) & @["ok"]

  test "requests cancelled in rateLimit use up nothing (#547)":
    proc run(): Future[seq[string]] {.async.} =
      let api = withMw(rateLimit(perSec = 1, burst = 1), canned())
      api.config.timeouts.total = 10_000
      let token = newCancelToken()
      var all = @[await outcome(api.get("http://mw.test/"))]
      var rest: seq[Future[string]]
      for _ in 0 ..< 20: rest.add outcome(api.get("http://mw.test/", cancel = token))
      rest.add outcome(api.get("http://mw.test/"))
      token.cancel()
      all.add await settled(rest)
      return all
    check waitFor(run()) == @["ok"] & sequtils.repeat("cancelled", 20) & @["ok"]

  test "rateLimit keeps the order, and gives up at once what cannot be in time (#547)":
    let ran = new seq[string]
    proc run(ran: ref seq[string]): Future[seq[string]] {.async.} =
      let limit = rateLimit(perSec = 20, burst = 1)
      let api = withMw(limit, canned(ran))
      let hasty = withMw(limit, canned(ran))
      hasty.config.timeouts.total = 1
      let token = newCancelToken()
      var all = @[outcome(api.get("http://mw.test/0"))]
      # The first one waits for its token when it is cancelled, the others for their turn.
      for _ in 0 ..< 3: all.add outcome(api.get("http://mw.test/cancelled", cancel = token))
      for i in 1 .. 4:
        all.add outcome(hasty.get("http://mw.test/late"))
        all.add outcome(api.get("http://mw.test/" & $i))
      token.cancel()
      return await settled(all)
    let start = getMonoTime()
    let all = waitFor(run(ran))
    let took = (getMonoTime() - start).inMilliseconds
    check all == @["ok"] & sequtils.repeat("cancelled", 3) &
                 sequtils.cycle(["timeout", "ok"], 4)
    check ran[] == @["/0", "/1", "/2", "/3", "/4"]
    check took >= 190              # four tokens at 20/s

  test "a wait in rateLimit longer than any single sleep raises at once":
    proc run(): Future[seq[string]] {.async.} =
      let api = withMw(rateLimit(perSec = 0.001, burst = 1), canned())
      api.config.timeouts.total = 70_000
      var all = @[await outcome(api.get("http://mw.test/"))]
      all.add await outcome(api.get("http://mw.test/"))
      return all
    let start = getMonoTime()
    check waitFor(run()) == @["ok", "timeout"]
    check (getMonoTime() - start).inMilliseconds < 10_000

  test "a cancelled waiter leaves the queue before its turn comes (#547)":
    let left = new int
    proc run(left: ref int): Future[seq[string]] {.async.} =
      let gate = newFuture[void]("test")
      let api = withMw(leaving(left), concurrencyLimit(1),
                       held(gate, new int, new int), canned())
      let token = newCancelToken()
      let first = outcome(api.get("http://mw.test/held"))
      let second = outcome(api.get("http://mw.test/", cancel = token))
      token.cancel()
      var all = @[await second]
      for _ in 0 ..< 100:
        if left[] > 0: break
        await sleepAsync(10)
      all.add "left " & $left[]
      gate.complete()
      all.add await first
      return all
    check waitFor(run(left)) == @["cancelled", "left 1", "ok"]
    check left[] == 2

  test "a second next takes a place in concurrencyLimit, too":
    let running = new int
    let peak = new int
    let ran = new seq[string]
    proc run(running, peak: ref int, ran: ref seq[string]): Future[seq[string]] {.async.} =
      let api = withMw(twice(), concurrencyLimit(1), slow(running, peak), canned(ran))
      var all: seq[Future[string]]
      for i in 0 ..< 3: all.add outcome(api.get("http://mw.test/"))
      return await settled(all)
    check waitFor(run(running, peak, ran)) == sequtils.repeat("ok", 3)
    check ran[].len == 6
    check peak[] == 1

  test "a PUT that the caller gives up drops the entry at once (#546)":
    # The PUT succeeds, but a middleware is still at work when the caller stops waiting.
    proc run(url: string, byToken: bool): Future[seq[string]] {.async.} =
      let store = newCacheStore()
      let reached = newFuture[void]("reached")
      let gate = newFuture[void]("gate")
      let audit = NaviMiddleware(proc(ctx: NaviContext): Future[void] {.async.} =
        await ctx.next()
        if ctx.req.verb == PUT:
          reached.complete()
          await gate)
      let reader = withMw(cache(store))
      let writer = withMw(cache(store), audit)
      if not byToken: writer.config.timeouts.total = 1000
      var all: seq[string]
      all.add (await reader.get(url)).body
      all.add (await reader.get(url)).body
      let token = newCancelToken()
      let put = outcome(writer.put(url, "x", cancel = token))
      await reached
      if byToken: token.cancel()
      all.add await put
      all.add (await reader.get(url)).body
      if not gate.finished: gate.complete()
      return all
    for (byToken, how) in [(true, "cancelled"), (false, "timeout")]:
      let s = startScript(answer(200, [fresh60], "v1"), answer(204),
                          answer(200, [fresh60], "v2"))
      check waitFor(run(s.url, byToken)) == @["v1", "v1", how, "v2"]
      check s.stop().len == 3

  test "a waiter that gives up does not keep a place in concurrencyLimit (#547)":
    let running = new int
    let peak = new int
    let ran = new seq[string]
    proc run(running, peak: ref int, ran: ref seq[string]): Future[seq[string]] {.async.} =
      let gate = newFuture[void]("test")
      let api = withMw(concurrencyLimit(1), held(gate, running, peak), canned(ran))
      var all = @[outcome(api.get("http://mw.test/held"))]
      let token = newCancelToken()
      api.config.timeouts.total = 50
      let late = outcome(api.get("http://mw.test/"))
      api.config.timeouts.total = 10_000
      all.add outcome(api.get("http://mw.test/", cancel = token))
      for i in 1 .. 5: all.add outcome(api.get("http://mw.test/" & $i))
      all.add outcome(api.get("http://mw.test/", cancel = token))
      let first = await late
      gate.complete()         # the place goes to the first with the token ...
      token.cancel()          # ... which is cancelled at the same moment
      return @[first] & (await settled(all))
    check waitFor(run(running, peak, ran)) == @["timeout", "ok", "cancelled"] & sequtils.repeat("ok", 5) &
                            @["cancelled"]
    check running[] == 0
    check peak[] == 1
    check ran[] == @["/held", "/1", "/2", "/3", "/4", "/5"]
