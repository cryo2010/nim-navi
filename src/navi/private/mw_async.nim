# Async middleware seam, `include`d by navi/<backend>/mw.nim for the three async
# backends (asyncdispatch, chronos, js). Defines the two backend templates the
# shared body expects and the factories that wait, then pulls in the shared ones. The
# includer imports its backend entry first, so NaviContext / NaviMiddleware / next /
# sleep / Future / newFuture are in scope; navi guarantees the same {.async.} closure
# source compiles on all three (chronos's gcsafe/raises burden is discharged in `next`).
#
# Not a standalone module -- do not `nim check` this file directly; it is compiled
# as part of each navi/<backend>/mw.nim.

import std/[importutils, lists]
import navi/core/[cancel, exchange, retry]
import navi/private/mw/ratelimit
when defined(js):
  import navi/backend/jsscope
else:
  import navi/private/guard_common    # armCancelHook

template mkMw(ctx, body: untyped) =
  result = (proc(ctx: NaviContext) {.async.} = body)
template chainNext(ctx: untyped) = await ctx.next()

privateAccess(NaviContext)

# --- a queue for a limited number of places ------------------------------------

type
  Waiter = ref object
    admitted: bool
    when defined(js): wake: proc ()   ## ends the wait; nil if there was no need for one
    else: turn: Future[void]          ## completes when admitted, or on `cancel`; nil if
                                      ## there was no need to wait
  Gate = ref object
    ## Lets a limited number of requests in, the others in order of arrival. A place that
    ## is given up goes straight to the next in the queue, so that none is lost or given
    ## away twice.
    places: int
    queue: DoublyLinkedList[Waiter]

proc newGate(places: int): Gate = Gate(places: places)

proc join(g: Gate): DoublyLinkedNode[Waiter] =
  ## Take a place, or queue for one. Every `join` needs its `quit`.
  result = newDoublyLinkedNode(Waiter())
  if g.places > 0:
    dec g.places
    result.value.admitted = true
  else:
    when not defined(js): result.value.turn = newFuture[void]("navi.mw.turn")
    g.queue.add result

proc quit(g: Gate, me: DoublyLinkedNode[Waiter]) =
  ## Leave the place, or the queue.
  if not me.value.admitted:
    g.queue.remove me
    return
  let heir = g.queue.head
  if heir.isNil:
    inc g.places
    return
  g.queue.remove heir
  heir.value.admitted = true
  when defined(js):
    if heir.value.wake != nil: heir.value.wake()
  else:
    if not heir.value.turn.finished: heir.value.turn.complete()

when defined(js):
  # The scope of the call ends these waits: `fetch` is not running yet.
  proc deadline(ctx: NaviContext): RetryDeadline = ctx.scope.deadline

  template awaitTurn(ctx: NaviContext, w: Waiter) =
    while not w.admitted:
      await ctx.scope.sleep(-1, proc (wake: proc ()) = w.wake = wake)
  template paceSleep(ctx: NaviContext, ms: int) = await ctx.scope.sleep(ms)

  template onGiveUp(ctx: NaviContext, act: CancelHook): int = ctx.scope.onEnd(act)
  template forget(ctx: NaviContext, id: int) = ctx.scope.forget(id)
else:
  # The guard around the whole request ends these waits. chronos cancels the code;
  # asyncdispatch cannot, and trips `cancel` instead: `next` checks that.
  template awaitTurn(ctx: NaviContext, w: Waiter) =
    if not w.admitted:
      let hook = armCancelHook(ctx.exchange.cancel, w.turn)
      try: await w.turn
      finally: ctx.exchange.cancel.disarmHook(hook)
  template paceSleep(ctx: NaviContext, ms: int) = await sleep(ms)

  # On chronos the token is nil: the guard waits until the cancelled code has ended.
  template onGiveUp(ctx: NaviContext, act: CancelHook): int = ctx.exchange.cancel.armHook(act)
  template forget(ctx: NaviContext, id: int) = ctx.exchange.cancel.disarmHook(id)

# --- factories -----------------------------------------------------------------

when not defined(js):
  proc concurrencyLimit*(maxInFlight: int): NaviMiddleware =
    ## Cap concurrent in-flight requests at `maxInFlight`; excess requests park on
    ## a FIFO queue until a slot frees. (Native async backends only -- on js the
    ## platform manages fetch concurrency.)
    let gate = newGate(maxInFlight)
    mkMw(ctx):
      if maxInFlight <= 0:
        chainNext(ctx)
      else:
        let me = gate.join()
        try:
          awaitTurn(ctx, me.value)
          chainNext(ctx)
        finally: gate.quit(me)

proc rateLimit*(perSec: float, burst = 0): NaviMiddleware =
  ## Token-bucket throttle: at most `perSec` requests/second sustained, up to
  ## `burst` at once (default ceil(perSec)). Over budget, requests wait their turn in
  ## the order they came. The wait counts against `timeouts.total`: a request that is
  ## first in the queue raises `TimeoutError` at once if its turn comes later than that.
  ## One that times out or is cancelled while it waits uses up nothing of the budget.
  let bucket = newTokenBucket(perSec, burst)
  let gate = newGate(1)       # only the first in the queue looks at the bucket
  mkMw(ctx):
    let me = gate.join()
    try:
      var waited = not me.value.admitted
      awaitTurn(ctx, me.value)
      while true:
        throwIfCancelled(ctx.exchange.cancel)      # before it takes a token
        if ctx.deadline.isSpent: raiseTotalTimeout(ctx.client.config)
        let ms = bucket.take(waited)
        if ms == 0: break
        # Not to wait in vain: the next in the queue has more time left.
        if ms >= ctx.deadline.remainingMs: raiseTotalTimeout(ctx.client.config)
        waited = true
        paceSleep(ctx, min(ms, maxPauseMs))
    finally: gate.quit(me)
    chainNext(ctx)

include navi/private/mw_common
