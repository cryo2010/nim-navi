## The life of one call on the JavaScript client.
##
## The runtime bounds nothing but a `fetch`, and there is more to a call: middleware, a
## producer that is drained first, the backoff between attempts, the caller's sink. A
## `Scope` spans all of it. It ends with an error when the time is up, the caller's
## `CancelToken` is tripped or the client is closed; the call then raises that error at
## once, and what was under way stops at its next step. JavaScript-only, compiled solely
## through `import navi/js`.

when not defined(js):
  {.error: "navi/backend/jsscope is JavaScript-only; compile with `nim js` via `import navi/js`.".}

import std/[asyncjs, jsffi]
import ../core/[cancel, response, retry]
import ./jserrors

proc setTimeout(cb: proc (), ms: int): JsObject {.importjs: "setTimeout(#, #)".}
proc clearTimeout(timer: JsObject) {.importjs: "clearTimeout(#)".}
proc unref(timer: JsObject) {.importjs: "#?.unref?.()".}
proc race[T](work: Future[T], ends: proc (fail: proc ())): Future[T] {.importjs:
  "Promise.race([#, new Promise((_, no) => (#)(no))])".}

proc weakRef(s: JsObject): JsObject {.importjs:
  "((s) => globalThis.WeakRef ? new WeakRef(s) : {deref: () => s})(#)".}
proc newRegistry(): JsObject {.importjs: """(globalThis.FinalizationRegistry
  ? new FinalizationRegistry((act) => act()) : {register: () => {}})@""".}
let collected = newRegistry()    ## runs what is registered for an object once that is gone

type Scope* = ref object
  why: ref CatchableError      ## what has ended it, or nil
  ended: CancelToken           ## holds what to do then
  timer: JsObject
  deadline: RetryDeadline      ## when the time is up, to see what still fits in
  outer: seq[tuple[token: CancelToken, id: int]]    ## what may end it

proc why*(s: Scope): ref CatchableError = s.why
  ## What has ended the scope, or nil.

proc deadline*(s: Scope): RetryDeadline = s.deadline
  ## The limit that the scope was made with.

proc check*(s: Scope) =
  ## Raise what has ended the scope, if anything has.
  if s.why != nil: rethrow s.why

proc onEnd*(s: Scope, act: CancelHook): int = s.ended.armHook(act)
  ## Do `act` when an error ends the scope, or now if one has. `forget` it with the result.
proc forget*(s: Scope, id: int) = s.ended.disarmHook(id)

proc stopTimer*(s: Scope) = clearTimeout(s.timer)

proc done*(s: Scope) =
  ## Nothing outside ends the scope any more: the call is over.
  s.stopTimer()
  for (token, id) in s.outer: token.disarmHook(id)
  s.outer.setLen(0)

proc ignore*(s: Scope, token: CancelToken) =
  ## `token` does not end the scope any more.
  for i in countdown(s.outer.high, 0):
    if s.outer[i].token == token:
      token.disarmHook(s.outer[i].id)
      s.outer.delete(i)

proc giveUp*(s: Scope, e: ref CatchableError) =
  if s.why != nil: return
  s.why = e
  s.done()
  s.ended.cancel()

proc startTimer*(s: Scope, ms: int, what = "request") =
  ## End the scope with a `TimeoutError` in `ms`, unless `stopTimer` comes first. 0 = never.
  if ms <= 0 or s.why != nil: return
  s.timer = setTimeout(proc () =
    s.giveUp(newError(TimeoutError, "navi: " & what & " timed out after " & $ms & " ms")), ms)

proc cancelled(): ref CatchableError = newError(RequestCancelledError, "navi: request cancelled")
proc closed*(): ref CatchableError = newError(ClientClosedError, "navi: the client is closed")

proc newScope*(cancel, closing: CancelToken, ms = 0): Scope =
  ## A scope that ends when `cancel` or `closing`, the end of the client, is tripped, and
  ## after `ms` (0 = no limit). `done` has to follow.
  let s = Scope(ended: newCancelToken(), deadline: initRetryDeadline(ms))
  s.outer.add (cancel, cancel.armHook(proc () {.gcsafe, raises: [].} = s.giveUp(cancelled())))
  s.outer.add (closing, closing.armHook(proc () {.gcsafe, raises: [].} = s.giveUp(closed())))
  s.startTimer(ms)
  s

proc watchWeakly(token: CancelToken, weak: JsObject, why: proc (): ref CatchableError): int =
  token.armHook(proc () {.gcsafe, raises: [].} =
    {.cast(gcsafe), cast(raises: []).}:
      let s = weak.deref().to(Scope)
      if not s.isNil: s.giveUp(why()))

proc handOver*(s: Scope, cancel, closing: CancelToken) =
  ## The scope of an open stream is the caller's from now on, who may drop the handle
  ## without a `close`. So the tokens, which outlive it, no longer keep it, and the timer
  ## does not keep the program running (Node). Not for a scope that a call is waiting in:
  ## the tokens can be all that holds on to such a call.
  unref(s.timer)
  let weak = weakRef(s.toJs)
  for (token, id) in s.outer: token.disarmHook(id)
  s.outer = @[(cancel, cancel.watchWeakly(weak, cancelled)),
              (closing, closing.watchWeakly(weak, closed))]
  let outer = s.outer
  discard collected.register(s.toJs, proc () =
    for (token, id) in outer: token.disarmHook(id))

proc within*(outer: Scope, ms = 0): Scope =
  ## A part of `outer`, which ends with it, or alone after `ms` (0 = no limit). `done` has
  ## to follow.
  let s = Scope(ended: newCancelToken())
  s.outer.add (outer.ended, outer.onEnd(proc () {.gcsafe, raises: [].} = s.giveUp(outer.why)))
  s.startTimer(ms)
  s

proc run*[T](s: Scope, work: Future[T]): Future[T] {.async.} =
  ## The result of `work`, or the end of the scope, whichever is first. `work` cannot be
  ## stopped from here: it has to `check` the scope after each `await`.
  ##
  ## It has begun by now, so `check` the scope before that. Whoever begins it should not do
  ## so in a closure that takes a request body along: that copies it (see `withoutBody`).
  var hook = 0
  try:
    let either = race(work, proc (fail: proc ()) =
      hook = s.onEnd(proc () {.gcsafe, raises: [].} =
        {.cast(gcsafe), cast(raises: []).}: fail()))
    when T is void: await either
    else: result = await either
  except:  # noqa: bare - see jserrors
    let e = caught("navi: ")
    s.check()
    rethrow e
  finally:
    s.forget(hook)

proc nowMs(): float {.importjs: "performance.now(@)".}
proc nextTurn(): Future[void] {.importjs: """(new Promise((done) => {
  if (globalThis.setImmediate) return setImmediate(done);
  if (!globalThis.MessageChannel) return setTimeout(done, 0);
  const {port1, port2} = new MessageChannel();
  port1.onmessage = () => { port1.close(); done(); };
  port2.postMessage(0);
}))@""".}
  ## Resolved by the event loop, once it has seen to timers and the network. With
  ## `setTimeout`, which makes a browser wait for 4 ms, only where there is nothing else:
  ## Workers may have neither of the two.

const sliceMs = 2.0
var sliceStart = 0.0

template yieldSlice*() =
  ## Give the event loop a turn if navi's reads have gone on for `sliceMs` without one: an
  ## `await` of what has already arrived does not go back to it, so timers and other
  ## requests would wait for as long as the peer keeps up. One slice for all reads, as on
  ## the native clients (see `fairness`). After a pause it gives a turn too many, which
  ## costs next to nothing.
  if nowMs() - sliceStart >= sliceMs:
    await nextTurn()
    sliceStart = nowMs()

proc sleep*(ms: int): Future[void] =
  ## A pause, resolved by the runtime's timer.
  newPromise(proc (resolve: proc ()) = discard setTimeout(resolve, ms))

proc sleep*(s: Scope, ms: int, onWake: proc (wake: proc ()) = nil): Future[void] {.async.} =
  ## A pause of `ms`, or without a limit if that is below zero. The end of the scope cuts it
  ## short, and so does a call of the `wake` that `onWake` is given.
  var timer: JsObject
  var hook = 0
  await newPromise(proc (resolve: proc ()) =
    if ms >= 0: timer = setTimeout(resolve, ms)
    if onWake != nil: onWake(resolve)
    hook = s.onEnd(proc () {.gcsafe, raises: [].} =
      {.cast(gcsafe), cast(raises: []).}: resolve()))
  clearTimeout(timer)
  s.forget(hook)
  s.check()
