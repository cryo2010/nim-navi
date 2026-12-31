## Shared spec: `timeouts.total` and `cancel()` end a call whatever its middleware does (#641,
## #642). Included by test_call_end.nim, test_call_end_async.nim and
## test_call_end_chronos.nim, which import their client and define `endBackend`, `scenario`,
## `middleware` (a named step), `pause` and `after` (async only: run something later).
let origin = startHops()

middleware(forEver, ctx):
  ## The retry loop of the guide, without an end.
  while true:
    try:
      await ctx.next()
      if ctx.res.ok: return
    except CatchableError: discard

middleware(tenTimes, ctx):
  for _ in 1 .. 10:
    try:
      await ctx.next()
      if ctx.res.ok: return
    except CatchableError: discard
  ctx.res = initResponse(299, "made up", "HTTP/1.1", initHeaders(), "")

middleware(fallback, ctx):
  try: await ctx.next()
  except CatchableError:
    ctx.res = initResponse(299, "made up", "HTTP/1.1", initHeaders(), "")

var unwound = 0
middleware(tidy, ctx):
  try: await ctx.next()
  finally: inc unwound

proc cancelling(token: CancelToken, nth: int): NaviMiddleware =
  ## Trips `token` before the `nth` request that comes through here.
  var seen = 0
  middleware(step, ctx):
    inc seen
    if seen == nth: token.cancel()
    await ctx.next()
  step

template endsWith(expected: string, body: untyped) =
  ## `body` raises `expected`, soon, and nothing more is sent after that.
  let start = getMonoTime()
  var got = "nothing"
  try:
    let r = body
    got = "status " & $r.status
  except CatchableError as e: got = $e.name & ": " & e.msg
  let ms = (getMonoTime() - start).inMilliseconds
  checkpoint got & " after " & $ms & " ms"
  check got.startsWith(expected)
  check ms < 5000
  pause(100)                      # one that was on its way may arrive late
  let sent = hits.load
  pause(60)
  check hits.load == sent

proc asStep(p: NaviMiddleware): NaviMiddleware = p

proc newApi(total: int, steps: varargs[NaviMiddleware, asStep]): Navi =
  var cfg = initNaviConfig()
  cfg.timeouts.total = total
  cfg.retry.limit = 0
  for s in steps: cfg.middleware.add s
  newNavi(cfg)

suite "the end of a call and its middleware (" & endBackend & ")":
  for (name, step) in {"for ever": NaviMiddleware(forEver), "ten times": tenTimes,
                       "not at all": fallback}:
    for path in ["/silent", "/busy"]:
      # The others get to their own end with /busy, for which they have the time.
      if name != "for ever" and path == "/busy": continue
      test "timeouts.total ends one that asks again " & name & ", " & path:
        scenario:
          let api = newApi(300, step)
          endsWith("TimeoutError"): await api.get(origin & path)
          await api.close()

    test "cancel() by a middleware ends one that asks again " & name:
      scenario:
        let token = newCancelToken()
        let nth = if name == "not at all": 1 else: 3
        let api = newApi(0, step, cancelling(token, nth))
        endsWith("RequestCancelledError"): await api.get(origin & "/busy", cancel = token)
        await api.close()

    when endBackend != "sync":
      for total in [0, 60_000]:
        test "cancel() from outside ends one that asks again " & name & ", total " & $total:
          scenario:
            let token = newCancelToken()
            let api = newApi(total, step)
            after(100, token.cancel())
            endsWith("RequestCancelledError"):
              await api.get(origin & "/silent", cancel = token)
            await api.close()

  test "an outer middleware is unwound, and one that asks again itself ends too":
    scenario:
      unwound = 0
      let api = newApi(300, tidy, forEver, tidy, forEver)
      endsWith("TimeoutError"): await api.get(origin & "/silent")
      check unwound == 2
      await api.close()

  when endBackend != "sync":
    test "the place in mw.concurrencyLimit is free again":
      scenario:
        let api = newApi(300, concurrencyLimit(1), forEver)
        endsWith("TimeoutError"): await api.get(origin & "/silent")
        check (await api.get(origin & "/ok")).status == 200
        await api.close()

    test "one that waits after the error does not hold the call up":
      scenario:
        middleware(lingering, ctx):
          try: await ctx.next()
          except CatchableError: await sleepAsync(waitMs(20_000))
          ctx.res = initResponse(299, "made up", "HTTP/1.1", initHeaders(), "")
        let api = newApi(0, lingering)
        let token = newCancelToken()
        after(100, token.cancel())
        endsWith("RequestCancelledError"):
          await api.get(origin & "/silent", cancel = token)
        await api.close()

    test "others get their turn while one asks in vain":
      scenario:
        let api = newApi(300, forEver)
        var ticks = 0
        proc ticking() {.async.} =
          while true:
            await sleepAsync(waitMs(10))
            inc ticks
        let ticker = ticking()
        endsWith("TimeoutError"): await api.get(origin & "/silent")
        let before = ticks
        await sleepAsync(waitMs(100))
        check ticks > before
        when compiles(ticker.cancelSoon()): await ticker.cancelAndWait()
        await api.close()

  test "a call that is not over is retried as before":
    scenario:
      let api = newApi(60_000, tidy, tenTimes)
      hits.store(0)
      check (await api.get(origin & "/busy")).status == 299
      check hits.load == 10
      await api.close()
