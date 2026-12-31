# The native chronos implementation, `include`d by navi/chronos.nim on non-js
# targets. Kept separate so the entry can fall back to navi/js under `nim js`
# without pulling in the chronos package (which has no JavaScript backend).

import std/[options, sequtils, tables]
import navi/private/[entryguard, streamguard, guard_common, remembered]
import navi/proto/sse
import navi/core/public
export sse.SseEvent, sse.defaultSseMinRetryMs
from navi/core/request import armExpiry, setOnExpiry, expireAttempt
import navi/core/[engine, pool, session, proxy, h2glue, sinkgate, exchange]
import navi/core/[redirect, cookies, digest, cancel, retry, response, url, helddefect]
import navi/core/decompress   # StreamDecoder, for the readChunk decode state
from navi/core/headers import contentEncoding
from navi/core/request import attach, addAuth, settings, callSettings, CallSettings, freeze
from navi/core/response import oneReadErr
import navi/proto/h1
import navi/proto/ws
import navi/backend/[chronos, chronos_timers, h2mux_chronos]
from navi/backend/timing import deadlineAfter, remainingMs, readTimeoutMsg, writeTimeoutMsg,
  budgetMs, naviTimerSliceMs
from navi/backend/lifetime import isClosed, onClose, forget, closedError
from navi/backend/unsent import ReadLimit, waitMs, QuietStep, quietInterval
from std/strutils import startsWith, find, splitLines, contains, toLowerAscii
from std/monotimes import getMonoTime, MonoTime, ticks, `+`, `-`, `<`  # stream whole-exchange
from std/times import Duration, initDuration, inMilliseconds  # deadline (sync parity)
when defined(naviHttp3):
  import navi/core/altsvc
  import navi/backend/quic_chronos

claimEntry("navi/chronos")
export public
export chronos except sleep     # which would clash with that of std/os (#676)

# --- per-backend prelude (provides what the shared body below relies on) ---

{.pragma: naviMwClosure, closure, gcsafe.}

when defined(naviHttp3):
  type QuicConn = QuicConnChronos
  template openQuicConn(host, port, sni, tls, connectMs,
                        totalMs, authority: untyped): untyped =
    openConnChronos(host, port, sni, tls, connectMs, totalMs, authority)

template msOf(ms: int): untyped = ms.milliseconds

proc spawnTask(fut: Future[void]) =
  ## Run a task that handles every error itself in the background.
  asyncSpawn fut

proc cancelPull(fut: Future[string]) {.gcsafe, raises: [].} =
  ## Cancel a body producer's pending chunk, which is no longer wanted.
  if not fut.finished: fut.cancelSoon()

proc awaitWithin[T](fut: Future[T], deadline: Future[void]): Future[bool] {.async.} =
  ## Wait for `fut`, giving up once the long-lived `deadline` completes; true if `fut`
  ## finished. Neither future is consumed, so ONE deadline can bound a whole series of
  ## waits instead of a fresh timer per wait (`race` drops its callbacks from the loser,
  ## so nothing accretes on the deadline either). `fut` is never cancelled -- a chronos
  ## read cancelled mid-flight loses its buffered bytes. The caller keeps at most one
  ## wait per deadline in flight (see the asyncdispatch twin, which needs that).
  if fut.finished: return true
  discard await race(fut, deadline)
  return fut.finished

proc newAbort(ms: int; cancel: CancelToken): CancelToken =
  ## What `guard` marks when it ends the request. Always there: the caller may be
  ## cancelled, whatever the limits are.
  newCancelMark()

proc guard[T](totalMs: int; fut: Future[T]; cancel: CancelToken;
              abort: CancelToken = nil): Future[T] {.async.} =
  ## Bound the whole operation by `timeout` and `cancel`. On either, the in-flight
  ## request is cancelled via chronos structured cancellation (its cleanup closes
  ## the socket) and TimeoutError / RequestCancelledError is raised. So is it if the
  ## caller is cancelled. `abort` is marked before that: see `newCancelMark`.
  ##
  ## A reply that comes after the cancellation does not count. It may be the first of two
  ## tries, or what a middleware put in the place of an error.
  ## Shared scaffolding (hook arming + expiry error) lives in guard_common; the
  ## race/cancelAndWait CORE below is chronos-specific and must not be unified.
  let ms = totalMs
  if ms <= 0 and cancel == nil and abort == nil:
    return await fut
  var cancelFut = newFuture[void]("navi.cancel")
  let hook = armCancelHook(cancel, cancelFut)
  var timer: Future[void] = nil
  let ends = Moment.now() + ms.milliseconds
  try:
    # CORE (chronos): race the future against cancel and a timer; on expiry the
    # future is structurally cancelled (cancelAndWait runs its cleanup).
    # The timer runs in slices, since a cancelled one stays in the loop's heap until it
    # is due: one per request, or per message of a WebSocket.
    try:
      while not (fut.finished or cancelFut.finished):
        if ms <= 0:
          discard await race(fut, cancelFut)
          break
        let left = ends - Moment.now()
        if left <= ZeroDuration: break
        timer = sleepAsync(min(left, naviTimerSliceMs.milliseconds))
        discard await race(fut, cancelFut, timer)
    except CancelledError as e:        # by the caller; `race` does not pass it on
      abort.cancel()
      await noCancel fut.cancelAndWait()
      raise e
    if fut.finished:
      if fut.failed: throwIfCancelled(cancel)   # a cancel wins over a failure then
      return await fut
    abort.cancel()
    await fut.cancelAndWait()
    when T isnot ref Response:
      # A task whose last wait had just ended finishes with its result all the same: a
      # chunk that would be missing, or an open connection.
      if fut.completed: return await fut
    raiseGuardExpiry(ms, cancel)
  finally:
    cancel.disarmHook(hook)
    if not cancelFut.finished: cancelFut.complete()
    if timer != nil and not timer.finished: timer.cancelSoon()

type Step = ref object
  ## A middleware that is running, and what its `next` has told it.
  asking: bool          ## it waits for a `next`
  asked: bool           ## it has called one before
  told: bool            ## one has failed because the call is over
  leaving: bool         ## `left` is about to be completed
  left: Future[void]    ## completed when nobody waits for it any more
  pauseMs: int          ## the last wait of `refuse`

proc newStep(): Step = Step(left: newFuture[void]("navi.step"))

const graceMs = 20
  ## How long a middleware may take to end after the call is over.

proc leaveSoon(step: Step) =
  ## The call is over: do not wait much longer for the middleware. It may never end, and
  ## what it catches it cannot be given again.
  if step.leaving or step.left.finished: return
  step.leaving = true
  sleepAsync(graceMs.milliseconds).addCallback(proc(_: pointer) {.gcsafe, raises: [].} =
    if not step.left.finished: step.left.complete())

template pass(step: Step, abort: CancelToken, work: Future[void]) =
  ## Wait for a middleware. A cancellation is passed on to it, and counts whether it goes
  ## along with that or not. If that is not the end of the call (`abort`), it comes from an
  ## outer middleware, which may try again: that has to wait until this one has ended.
  let running = work
  var gone: ref CancelledError
  if not running.finished:
    try: discard await race(FutureBase(running), FutureBase(step.left))
    except CancelledError as e:
      gone = e
      running.cancelSoon()
      while not (running.finished or step.left.finished):
        if abort.cancelled and not step.asking: step.leaveSoon()     # maybe only by now
        discard await noCancel race(FutureBase(running), FutureBase(step.left),
                                    FutureBase(sleepAsync(graceMs.milliseconds)))
  if gone != nil: raise gone
  if not running.finished: raise newException(RequestCancelledError, "navi: request cancelled")
  await running

template refuse(step: Step) =
  ## The middleware was told that the call is over, and asks again. Here it is left behind:
  ## chronos lets nothing but a `CatchableError` out of an async proc. The longer and longer
  ## wait lets a loop with an end come to it, and one without take next to no time.
  if not step.left.finished: step.left.complete()
  step.pauseMs = max(10, min(2 * step.pauseMs, high(int32).int))
  await sleepAsync(step.pauseMs.milliseconds)

proc sharedWait[T](task: Future[T]; abort: CancelToken = nil) {.async.} =
  ## Wait for a task that others wait for too, without reading its outcome. `join`, since
  ## a plain `await` would cancel the task if the one who waits is cancelled.
  await task.join()

template giveUp(task: Future[void]; stop: CancelToken) =
  ## End a connect that nobody waits for any more, and wait until it has cleaned up.
  await noCancel task.cancelAndWait()

proc settlesWithin(fut: Future[void]; ms: int): Future[bool] {.async.} =
  ## Whether `fut` finishes within `ms`. It is left running if not.
  return await fut.withinMs(ms)

proc runSoon(work: proc() {.gcsafe, raises: [].}) {.gcsafe, raises: [].} =
  ## Have the event loop run `work`.
  callSoon(proc(udata: pointer) {.gcsafe, raises: [].} = work())

template dropTask(fut: Future[void]) =
  if not fut.finished: fut.cancelSoon()

proc arrivesWithin(reading: Future[string]; ms: int): Future[bool] {.async.} =
  ## Whether the read a WebSocket keeps has ended, with data or an error, within `ms` or
  ## `naviTimerSliceMs`, if that is less (see the asyncdispatch twin). `join`, since
  ## cancelling the read could lose the bytes it has already taken.
  return await withTimeout(reading.join(), min(ms, naviTimerSliceMs).milliseconds)

proc arrives(reading: Future[string]; ms: int; wait: var Future[bool]): Future[bool] =
  ## (`wait` is for the asyncdispatch twin. Here a cancelled `receive` would end the wait
  ## of another one that shared it.)
  arrivesWithin(reading, ms)

include navi/private/impl_common
