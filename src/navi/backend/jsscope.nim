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
import ../core/[cancel, response]
import ./jserrors

proc setTimeout(cb: proc (), ms: int): JsObject {.importjs: "setTimeout(#, #)".}
proc clearTimeout(timer: JsObject) {.importjs: "clearTimeout(#)".}
proc unref(timer: JsObject) {.importjs: "#?.unref?.()".}
proc race[T](work: Future[T], ends: proc (fail: proc ())): Future[T] {.importjs:
  "Promise.race([#, new Promise((_, no) => (#)(no))])".}

type Scope* = ref object
  why: ref CatchableError      ## what has ended it, or nil
  ended: CancelToken           ## holds what to do then
  timer: JsObject
  outer: seq[tuple[token: CancelToken, id: int]]    ## what may end it

proc why*(s: Scope): ref CatchableError = s.why
  ## What has ended the scope, or nil.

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

proc letExit*(s: Scope) = unref(s.timer)
  ## Do not let the timer keep the program running (Node).

proc newScope*(cancel, closing: CancelToken, ms = 0): Scope =
  ## A scope that ends when `cancel` or `closing`, the end of the client, is tripped, and
  ## after `ms` (0 = no limit). `done` has to follow.
  let s = Scope(ended: newCancelToken())
  s.outer.add (cancel, cancel.armHook(proc () {.gcsafe, raises: [].} =
    s.giveUp(newError(RequestCancelledError, "navi: request cancelled"))))
  s.outer.add (closing, closing.armHook(proc () {.gcsafe, raises: [].} =
    s.giveUp(newError(ClientClosedError, "navi: the client is closed"))))
  s.startTimer(ms)
  s

proc within*(outer: Scope, ms = 0): Scope =
  ## A part of `outer`, which ends with it, or alone after `ms` (0 = no limit). `done` has
  ## to follow.
  let s = Scope(ended: newCancelToken())
  s.outer.add (outer.ended, outer.onEnd(proc () {.gcsafe, raises: [].} = s.giveUp(outer.why)))
  s.startTimer(ms)
  s

proc run*[T](s: Scope, work: proc (): Future[T]): Future[T] {.async.} =
  ## The result of `work`, or the end of the scope, whichever is first. `work` cannot be
  ## stopped from here: it has to `check` the scope after each `await`.
  var hook = 0
  try:
    s.check()
    let either = race(work(), proc (fail: proc ()) =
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

proc sleep*(ms: int): Future[void] =
  ## A pause, resolved by the runtime's timer.
  newPromise(proc (resolve: proc ()) = discard setTimeout(resolve, ms))

proc sleep*(s: Scope, ms: int): Future[void] {.async.} =
  ## A pause that the end of the scope cuts short.
  var timer: JsObject
  var hook = 0
  await newPromise(proc (resolve: proc ()) =
    timer = setTimeout(resolve, ms)
    hook = s.onEnd(proc () {.gcsafe, raises: [].} =
      {.cast(gcsafe), cast(raises: []).}: resolve()))
  clearTimeout(timer)
  s.forget(hook)
  s.check()
