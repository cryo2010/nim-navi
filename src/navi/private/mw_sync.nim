# Sync middleware seam, `include`d by navi/mw.nim (the sync client). Defines the two
# backend templates the shared body expects and the factories that wait, then pulls in
# the shared ones. The sync NaviMiddleware is a plain `proc(ctx)` with no Future, and its
# `next()` / `sleep()` are blocking -- unlike the async trio, which shares
# private/mw_async.
#
# Not a standalone module -- compiled as part of navi/mw.nim.

import std/[importutils, os]
import navi/core/[cancel, exchange, retry]
import navi/private/mw/ratelimit

template mkMw(ctx, body: untyped) =
  result = (proc(ctx: NaviContext) = body)
template chainNext(ctx: untyped) = ctx.next()

template onGiveUp(ctx: NaviContext, act: CancelHook): int = 0     # nobody else is running
template forget(ctx: NaviContext, id: int) = discard

privateAccess(NaviContext)

proc concurrencyLimit*(maxInFlight: int): NaviMiddleware =
  ## No-op on the sync client: requests are already serial, so there is nothing to
  ## limit. Provided for source-compatibility with the async backends.
  discard maxInFlight
  result = proc(ctx: NaviContext) = ctx.next()

proc rateLimit*(perSec: float, burst = 0): NaviMiddleware =
  ## Token-bucket throttle: at most `perSec` requests/second sustained, up to
  ## `burst` at once (default ceil(perSec)). Over budget, the request blocks until its
  ## turn. The wait counts against `timeouts.total`: a request whose turn comes later
  ## than that raises `TimeoutError` at once, and uses up nothing of the budget.
  let bucket = newTokenBucket(perSec, burst)
  mkMw(ctx):
    var waited = false
    while true:
      throwIfCancelled(ctx.exchange.cancel)
      if ctx.deadline.isSpent: raiseTotalTimeout(ctx.client.config)
      let ms = bucket.take(waited)
      if ms == 0: break
      if ms >= ctx.deadline.remainingMs: raiseTotalTimeout(ctx.client.config)
      sleep(min(ms, maxPauseMs))
      waited = true
    ctx.next()

include navi/private/mw_common
