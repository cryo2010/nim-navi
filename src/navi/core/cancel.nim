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

  CancelHook* = proc() {.closure, gcsafe, raises: [].}
  CancelToken* = ref object
    fired: bool
    hooks: seq[tuple[id: int, run: CancelHook]]
      ## async wakeups, one per request in flight; none on the sync backend
    lastId: int

proc newCancelToken*(): CancelToken = CancelToken()

proc cancel*(t: CancelToken) =
  ## Trip the token. Idempotent; safe to call from a middleware, a timer, or
  ## (for the async backends) another task in the same event loop.
  if t == nil or t.fired: return
  t.fired = true
  let hooks = move(t.hooks)          # each may disarm others while it runs
  for h in hooks: h.run()

proc cancelled*(t: CancelToken): bool =
  ## Whether the token has been tripped.
  t != nil and t.fired

proc throwIfCancelled*(t: CancelToken) =
  ## Cooperative checkpoint: raise `RequestCancelledError` if the token is tripped.
  if t != nil and t.fired:
    raise newException(RequestCancelledError, "navi: request cancelled")

proc armHook*(t: CancelToken, h: CancelHook): int {.discardable.} =
  ## Backend-internal: register the wakeup that aborts an in-flight request, and return
  ## the id to disarm it with. If the token is already tripped, fires it at once so no
  ## cancellation is missed.
  if t == nil or h == nil: return
  if t.fired:
    h()
    return
  inc t.lastId
  t.hooks.add (t.lastId, h)
  t.lastId

proc disarmHook*(t: CancelToken, id: int) =
  ## Backend-internal: drop one request's wakeup once it has settled, so the token
  ## holds no reference to the finished request's future. Others keep theirs.
  if t == nil: return
  for i in 0 ..< t.hooks.len:
    if t.hooks[i].id == id:
      t.hooks.del i
      return
