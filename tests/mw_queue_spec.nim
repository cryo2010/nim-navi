## Shared spec for the waits in `rateLimit` and `concurrencyLimit` on the async native
## backends, `include`d by test_mw_async.nim and test_mw_chronos.nim.

proc canned(): NaviMiddleware =
  result = proc(ctx: NaviContext): Future[void] {.async.} =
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

proc outcome(f: Future[Response]): Future[string] {.async.} =
  try:
    discard await f
    return "ok"
  except navi_errors.TimeoutError: return "timeout"
  except RequestCancelledError: return "cancelled"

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

  test "a waiter that gives up does not keep a place in concurrencyLimit (#547)":
    let running = new int
    let peak = new int
    proc run(running, peak: ref int): Future[seq[string]] {.async.} =
      let gate = newFuture[void]("test")
      let api = withMw(concurrencyLimit(1), held(gate, running, peak), canned())
      var all = @[outcome(api.get("http://mw.test/held"))]
      let token = newCancelToken()
      api.config.timeouts.total = 50
      let late = outcome(api.get("http://mw.test/"))
      api.config.timeouts.total = 10_000
      all.add outcome(api.get("http://mw.test/", cancel = token))
      for _ in 0 ..< 5: all.add outcome(api.get("http://mw.test/"))
      all.add outcome(api.get("http://mw.test/", cancel = token))
      let first = await late
      gate.complete()         # the place goes to the first with the token ...
      token.cancel()          # ... which is cancelled at the same moment
      return @[first] & (await settled(all))
    check waitFor(run(running, peak)) == @["timeout", "ok", "cancelled"] & sequtils.repeat("ok", 5) &
                            @["cancelled"]
    check running[] == 0
    check peak[] == 1
