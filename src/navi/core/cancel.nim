## Request cancellation.
##
## A `CancelToken` is created by the caller, passed to a request, and tripped by
## `cancel()`. On the async backends (asyncdispatch/chronos/js) tripping it
## aborts the in-flight request; on the sync backend it is cooperative -- checked
## at request checkpoints, it cannot interrupt a socket read already blocked in a
## syscall (use `timeout` for that). One token may guard several requests.

type
  RequestCancelledError* = object of CatchableError
    ## Raised by a request whose `CancelToken` was cancelled.

  CallEnded* {.warning[InheritFromException]: off.} = object of Exception
    ## Backend-internal: raised by `next` when a middleware asks again although it has been
    ## told that the call is over. Not a `CatchableError`, or a loop that tries again after
    ## every error would never end. The `next` that runs this middleware takes it for the
    ## error that ended the call.

  CancelHook* = proc() {.closure, gcsafe, raises: [].}

  CancelToken* = ref object
    fired: bool
    hookless: bool        ## see `newCancelMark`
    lastId: int
    hooks: seq[tuple[id: int, run: CancelHook]]
      ## What to wake or tear down, one entry for every request and every step of one
      ## that is under way. Always empty on the sync backend.

proc newCancelToken*(): CancelToken = CancelToken()

proc newCancelMark*(): CancelToken = CancelToken(hookless: true)
  ## Backend-internal: a token that is only looked at, and runs no hooks. chronos cancels
  ## the code itself, and a hook that took down its connection as well would get in the way.
  ## But that cancellation is an ordinary exception which is delivered once, so a handler can
  ## swallow it; the mark still says that the request is over.

proc cancel*(t: CancelToken) =
  ## Trip the token. Idempotent; safe to call from a middleware, a timer, or
  ## (for the async backends) another task in the same event loop.
  if t == nil or t.fired: return
  t.fired = true
  let hooks = move t.hooks       # each runs once, and may disarm others
  for h in hooks: h.run()

proc cancelled*(t: CancelToken): bool =
  ## Whether the token has been tripped.
  t != nil and t.fired

proc throwIfCancelled*(t: CancelToken) =
  ## Cooperative checkpoint: raise `RequestCancelledError` if the token is tripped.
  if t != nil and t.fired:
    raise newException(RequestCancelledError, "navi: request cancelled")

proc armHook*(t: CancelToken, h: CancelHook): int {.discardable.} =
  ## Backend-internal: register what aborts an in-flight request, and return the id to
  ## `disarmHook` it with. If the token is already tripped, runs it at once so that no
  ## cancellation is missed. A nil token or hook does nothing, nor does a `newCancelMark`.
  if t == nil or h == nil or t.hookless: return
  if t.fired:
    h()
    return
  inc t.lastId
  t.hooks.add (t.lastId, h)
  t.lastId

proc disarmHook*(t: CancelToken, id: int) =
  ## Backend-internal: drop a hook once what it aborts has settled, so the token holds
  ## no reference to it. Does nothing if the hook has run or is gone.
  if t == nil: return
  for i in countdown(t.hooks.high, 0):
    if t.hooks[i].id == id:
      t.hooks.delete(i)
      return

template raiseCancellation*(e: typed) =
  ## Re-raise `e` if it is a structured cancellation: an expired `timeouts.total` or
  ## `attempt`, a CancelToken, or the caller cancelling the future. chronos delivers it
  ## once, as an ordinary exception, so a handler that goes on to replay or retry has
  ## swallowed it and the request runs on without any limit. `CancelledError` is looked
  ## up where this is used, so it does nothing on the other backends.
  when declared(CancelledError):
    if e of CancelledError: raise
