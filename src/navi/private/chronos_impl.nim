# The native chronos implementation, `include`d by navi/chronos.nim on non-js
# targets. Kept separate so the entry can fall back to navi/js under `nim js`
# without pulling in the chronos package (which has no JavaScript backend).

import std/[options, tables]
import navi/private/[entryguard, streamguard, guard_common]
import navi/proto/sse
import navi/core/public
export sse.SseEvent, sse.defaultSseMinRetryMs
import navi/core/[engine, pool, session, proxy, h2glue, sinkgate]
import navi/core/[redirect, cookies, digest, cancel, retry, response]
import navi/core/decompress   # StreamDecoder, for the readChunk decode state
import navi/proto/h1
import navi/proto/ws
import navi/backend/[chronos, h2mux_chronos]
from navi/backend/timing import deadlineAfter
from std/strutils import startsWith, find, splitLines, contains, toLowerAscii
from std/monotimes import getMonoTime, MonoTime, `+`, `-`, `<`  # stream whole-exchange
from std/times import Duration, initDuration, inMilliseconds  # deadline (sync parity)
when defined(naviHttp3):
  import navi/core/altsvc
  import navi/backend/quic_chronos
  from navi/backend/timing import readTimeoutMsg, writeTimeoutMsg

claimEntry("navi/chronos")
export public, chronos

# --- per-backend prelude (provides what the shared body below relies on) ---

{.pragma: naviMwClosure, closure, gcsafe.}

when defined(naviHttp3):
  type QuicConn = QuicConnChronos
  template openQuicConn(host, port, sni, tls, maxBody, connectMs,
                        totalMs, authority: untyped): untyped =
    openConnChronos(host, port, sni, tls, maxBody, connectMs, totalMs, authority)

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
  if ms > 0: timer = sleepAsync(ms.milliseconds)
  try:
    # CORE (chronos): race the future against cancel and a timer; on expiry the
    # future is structurally cancelled (cancelAndWait runs its cleanup).
    var cands = @[FutureBase(fut), FutureBase(cancelFut)]
    if timer != nil: cands.add(FutureBase(timer))
    try: discard await race(cands)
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
  return await withTimeout(fut.join(), ms.milliseconds)

proc runSoon(work: proc() {.gcsafe, raises: [].}) {.gcsafe, raises: [].} =
  ## Have the event loop run `work`.
  callSoon(proc(udata: pointer) {.gcsafe, raises: [].} = work())

template dropTask(fut: Future[void]) =
  if not fut.finished: fut.cancelSoon()

include navi/private/impl_common

# kaRecv: per-backend (forward-declared in the shared body). chronos can't cancel a
# read without losing its buffered bytes, so the in-flight read is raced against a
# timer (cancelled on the read's completion) rather than withTimeout'd.
proc kaRecv(ws: WebSocket): Future[string] {.async.} =
  ## One read chunk. With keepalive off, a plain read. With it on, a single
  ## outstanding read is kept in `pendingRecv` (raced against a timer, so a timed-out
  ## read is never cancelled and cannot lose bytes): on an idle interval send a ping,
  ## and on a second idle interval with a ping still unanswered, declare the peer dead.
  if ws.keepAlive <= 0: return await ws.recvRaw()
  while true:
    if ws.pendingRecv == nil: ws.pendingRecv = ws.recvRaw()
    let timer = sleepAsync(ws.keepAlive.milliseconds)
    discard await race(ws.pendingRecv, timer)
    if ws.pendingRecv.finished:
      await timer.cancelAndWait()
      let chunk = ws.pendingRecv.read()     # completed (re-raises a read error)
      ws.pendingRecv = nil
      ws.pingOutstanding = false            # any inbound byte proves liveness
      return chunk
    if ws.pingOutstanding:                   # pinged last interval, still nothing back
      ws.open = false
      # Drop the parked read with the transport it was reading from: kept, it would
      # be awaited again by the next receive() and never complete.
      ws.pendingRecv = nil
      try: await ws.closeRaw() except CatchableError: discard
      raise newException(TimeoutError, "navi: websocket keepalive timed out")
    await ws.sendControl(opPing, "")
    ws.pingOutstanding = true
