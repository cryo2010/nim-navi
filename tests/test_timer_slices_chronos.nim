## chronos keeps a cancelled timer until it is due, so a long limit must not set one per
## request or read: see backend/chronos_timers. (asyncdispatch: test_async_guard_retention.)
import unittest
import std/heapqueue
import pkg/chronos
import navi/chronos as navic
import ./support

suite "timers of a long limit, chronos":
  test "requests should not leave theirs behind":
    const requests = 100
    var th: Thread[FixedBodyCtx]
    var port: int
    startFixedBody(th, port, responses = requests, bodyBytes = 20_000)
    proc run(): Future[int] {.async.} =
      var cfg = initNaviConfig()
      cfg.timeouts.read = 600_000
      cfg.timeouts.total = 600_000
      cfg.timeouts.connect = 600_000
      let api = newNavi(cfg)
      # What was cancelled is cleared out up to the first timer that was not.
      let waiting = sleepAsync(300.seconds)
      for _ in 1 .. requests:
        doAssert (await api.get("http://127.0.0.1:" & $port & "/")).body.len == 20_000
      await sleepAsync(1200.milliseconds)
      result = getThreadDispatcher().timers.len
      await waiting.cancelAndWait()
      await api.close()
    check (waitFor run()) < 10
    joinThread(th)
