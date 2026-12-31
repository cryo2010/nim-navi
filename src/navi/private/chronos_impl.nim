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
from navi/core/request import attach
from navi/core/response import oneReadErr
import navi/proto/h1
import navi/proto/ws
import navi/backend/[chronos, chronos_timers, h2mux_chronos]
from navi/backend/timing import deadlineAfter, remainingMs, readTimeoutMsg,
  budgetMs, naviTimerSliceMs
from navi/backend/lifetime import isClosed, onClose, forget
from navi/backend/unsent import ReadLimit, waitMs, QuietStep, quietInterval
from std/strutils import startsWith, find, splitLines, contains, toLowerAscii
from std/monotimes import getMonoTime, MonoTime, ticks, `+`, `-`, `<`  # stream whole-exchange
from std/times import Duration, initDuration, inMilliseconds  # deadline (sync parity)
when defined(naviHttp3):
  import navi/core/altsvc
  import navi/backend/quic_chronos
  from navi/backend/timing import readTimeoutMsg, writeTimeoutMsg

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

template newAbort(ms: int; cancel: CancelToken): CancelToken =
  ## chronos cancels the code itself, so there is nothing to take down from outside.
  CancelToken(nil)

proc guard[T](totalMs: int; fut: Future[T]; cancel: CancelToken;
              abort: CancelToken = nil): Future[T] {.async.} =
  ## Bound the whole operation by `timeout` and `cancel`. On either, the in-flight
  ## request is cancelled via chronos structured cancellation (its cleanup closes
  ## the socket) and TimeoutError / RequestCancelledError is raised. So is it if the
  ## caller is cancelled.
  ## Shared scaffolding (hook arming + expiry error) lives in guard_common; the
  ## race/cancelAndWait CORE below is chronos-specific and must not be unified.
  let ms = totalMs
  if ms <= 0 and cancel == nil:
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
      await noCancel fut.cancelAndWait()
      if not fut.completed: raise e
    if fut.finished:
      if fut.failed: throwIfCancelled(cancel)   # a cancel wins over a failure then
      return await fut
    await fut.cancelAndWait()
    # A task whose last wait had just ended finishes with its result all the same. That
    # may be an open connection (a stream, a WebSocket), which only the caller can close.
    if fut.completed: return await fut
    raiseGuardExpiry(ms, cancel)
  finally:
    cancel.disarmHook(hook)
    if not cancelFut.finished: cancelFut.complete()
    if timer != nil and not timer.finished: timer.cancelSoon()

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
