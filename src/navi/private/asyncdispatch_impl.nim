# The native asyncdispatch implementation, `include`d by navi/asyncdispatch.nim
# on non-js targets. Kept separate so the entry can fall back to navi/js under
# `nim js` without pulling in std/asyncdispatch (which has no JS backend).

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
import navi/backend/[asyncdispatch, h2mux]
from std/strutils import startsWith, find, splitLines, contains, toLowerAscii
from std/monotimes import getMonoTime, MonoTime, `+`, `-`  # stream whole-exchange
from std/times import Duration, initDuration, inMilliseconds  # deadline (sync parity)
when defined(naviHttp3):
  import navi/core/altsvc
  import navi/backend/quic_async

claimEntry("navi/asyncdispatch")
export public, asyncdispatch

# --- per-backend prelude (provides what the shared body below relies on) ---

{.pragma: naviMwClosure, closure.}

when defined(naviHttp3):
  type QuicConn = QuicConnAsync
  template openQuicConn(host, port, sni, tls, maxBody, connectMs,
                        totalMs: untyped): untyped =
    openConnAsync(host, port, sni, tls, maxBody, connectMs, totalMs)

template msOf(ms: int): int = ms

proc spawnTask(fut: Future[void]) =
  ## Run a task that handles every error itself in the background.
  asyncCheck fut

proc cancelPull(fut: Future[string]) {.gcsafe, raises: [].} =
  ## Tell a body producer that its pending chunk is no longer wanted. asyncdispatch
  ## cannot cancel: the pull stays pending until the producer completes it, and the
  ## chunk is then dropped.
  discard fut

proc awaitWithin[T](fut: Future[T], deadline: Future[void]): Future[bool] =
  ## Wait for `fut`, giving up once the long-lived `deadline` completes; true if `fut`
  ## finished. Neither future is consumed, so ONE deadline can bound a whole series of
  ## waits instead of a fresh timer per wait: `withTimeout` leaves its losing
  ## `sleepAsync` in the dispatcher's timer heap for the full timeout, so per-wait
  ## timers accrete under a flood.
  ##
  ## The caller must keep at most one wait per deadline in flight: asyncdispatch has no
  ## removeCallback, so a won wait clears the deadline's callbacks wholesale, which
  ## would drop a second waiter's too. A callback left behind on a timed-out `fut` is
  ## harmless -- it finds the result already finished.
  let res = newFuture[bool]("navi.awaitWithin")
  if fut.finished or deadline.finished:
    res.complete(fut.finished)
    return res
  proc settle() {.closure, gcsafe.} =
    if not res.finished:
      deadline.clearCallbacks()
      res.complete(fut.finished)
  fut.addCallback(settle)
  deadline.addCallback(settle)
  res

proc guard[T](totalMs: int; fut: Future[T];
              cancel: CancelToken): Future[T] {.async.} =
  ## Bound the whole request (all attempts) by `timeout` and `cancel`. On expiry
  ## or cancellation the abandoned future runs to completion in the background
  ## (asyncdispatch has no true cancellation); its socket is later reclaimed.
  ## Shared scaffolding (hook arming + expiry error) lives in guard_common; the
  ## await/timeout CORE below is asyncdispatch-specific and must not be unified.
  ##
  ## The timeout must not outlive the request it bounds. asyncdispatch cannot take a
  ## `sleepAsync` back off the dispatcher's timer heap, so until this used `withinMs`
  ## (issue #468) a won race left the whole race behind in it. Verified against
  ## std/asyncdispatch, the chain from a spent `sleepAsync(ms)` was:
  ##
  ##   dispatcher.timers -> timerFut -> timerFut.callbacks -> the `callback=`
  ##     wrapper -> `or`'s `cb` env -> the `or` future this proc awaited
  ##
  ## and it stopped there only because `complete` runs a future's callbacks and then
  ## nils the list (asyncfutures' `call`), which is what unhooked this proc's
  ## continuation -- and with it the env holding `fut`, the response and its body.
  ## So the response escaped by an accident of ordering, but two futures and two
  ## closures per request did not: ~2.1 KB each, held for the rest of `totalMs`
  ## (~0.7 KB in a release build, which captures no stack traces). That is a heap
  ## that grows with request rate x `totalMs`, i.e. `timeouts.total` meaning "memory
  ## retained for this long" -- 610 MB at 12k req/s with a 60 s total. `withinMs`
  ## keeps the timer in a local, races it explicitly, unlinks it the moment the
  ## request wins, and slices a long bound so the spent entry (which cannot be
  ## removed) is reclaimed within a second instead of in `totalMs`.
  ##
  ## The reverse case is unchanged: on expiry or cancellation `fut` is abandoned and
  ## drains in the background, and the callback `withinMs` leaves on it holds an
  ## emptied env, so the losers do not keep each other (or the timer) alive either.
  ## (chronos never had this: its guard cancels the timer in its `finally`.)
  let ms = totalMs
  if ms <= 0 and cancel == nil:
    return await fut
  var cancelFut = newFuture[void]("navi.cancel")
  armCancelHook(cancel, cancelFut)
  try:
    # CORE (asyncdispatch): race the future against cancel and -- when there is one
    # -- a timer, dropping the loser's hold on the winner either way; on expiry
    # `fut` is left to drain in the background (no cancellation). `withinMs` never
    # fails, so a failed request surfaces through `fut.read` below, as before.
    discard await withinMs(fut, ms, cancelFut)
    if fut.finished:
      return fut.read
    raiseGuardExpiry(ms, cancel)
  finally:
    # Completing `cancelFut` here runs (and so clears) the callback `withinMs` left
    # on it when the request won, which is what releases the race's closure env.
    if cancel != nil: cancel.disarmHook()
    if not cancelFut.finished: cancelFut.complete()

include navi/private/impl_common

# kaRecv: per-backend (forward-declared in the shared body). asyncdispatch has no
# cancellation, so a single in-flight read is parked in `pendingRecv` and raced
# against a timeout via withTimeout, kept across timeouts so it is never orphaned.
# This one keeps `withTimeout` rather than the backend's `withinMs` (issue #468):
# the SAME parked read is re-raced once per keepalive interval, and withTimeout's
# replacing `callback=` leaves exactly one callback on it however long it is parked
# (and clears it on a timeout), where an appending race would leave one spent
# callback per interval. The timer it loses is a keepalive interval long, bounded by
# one per parked read rather than one per request, and holds no request state.
proc kaRecv(ws: WebSocket): Future[string] {.async.} =
  ## One read chunk. With keepalive off, a plain read. With it on, a single
  ## outstanding read is kept in `pendingRecv` (so a timed-out read is never
  ## orphaned to steal the next bytes): on an idle interval send a ping, and on a
  ## second idle interval with a ping still unanswered, declare the peer dead.
  if ws.keepAlive <= 0: return await ws.recvRaw()
  while true:
    if ws.pendingRecv == nil: ws.pendingRecv = ws.recvRaw()
    if await withTimeout(ws.pendingRecv, ws.keepAlive):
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
    await ws.sendRaw(encodeFrame(opPing, ""))
    ws.pingOutstanding = true
