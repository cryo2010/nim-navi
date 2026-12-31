## Closes what a handle holds if the handle is dropped without being drained or closed.
##
## The handles carry many managed fields. A custom `=destroy` on the handle itself would
## suppress the compiler's field destruction and leak them, so the handle holds one of
## these guards as a plain field instead, and only this minimal guard has a destructor.
## It runs the `dispose` it was given unless `disarm` or `closeNow` came first.
##
## A destructor must not follow a `ref` that the garbage collector knows of. When a handle
## is part of a cycle (the closure of an `{.async.}` proc that uses it is enough), ORC
## frees the cycle in any order and sets the references in it to nil first, so `dispose`
## would run on an environment that is gone. The guard therefore owns `dispose` through a
## raw pointer with a reference count of its own: that keeps the closure, and everything
## it captured, out of the garbage until the guard has let go of it. `dispose` must not
## capture the handle, or nothing would ever drop that.
##
## The handles are declared as `Handle* = HandleRef`, ahead of `HandleRef = ref ...`. When
## a program names a `ref` type of another module by `type T = navi.Navi` or
## `typeof(newNavi())`, Nim (2.2.10) copies the type with the mark that its destructor is
## made, but without the destructor. `reset`, and with it `del` and `clear` of a `Table`,
## then only sets the reference to nil: nothing is released. A copied alias still leads to
## the type itself. That Nim keeps the alias takes the forward reference; it replaces one
## to a type that it already knows by that type. So does a generic proc: the type of what
## `id(newNavi())` or `default(Navi)` returns is `NaviRef`, whose copy is still broken.

type
  Disposer = ref object
    run: proc() {.gcsafe, raises: [].}
  StreamGuardObj = object
    owned: pointer           ## a `Disposer`; nil once disarmed
  StreamGuard* = ref StreamGuardObj

proc release(g: var StreamGuardObj, run: bool) {.raises: [].} =
  if g.owned == nil: return
  let d = cast[Disposer](g.owned)
  g.owned = nil              # first: `run` may end up here again
  if run: d.run()
  GC_unref(d)

proc `=destroy`(g: var StreamGuardObj) = g.release(run = true)

proc newStreamGuard*(dispose: proc() {.gcsafe, raises: [].}): StreamGuard =
  ## Arm a guard with the teardown to run if the handle is dropped undrained.
  let d = Disposer(run: dispose)
  GC_ref(d)
  StreamGuard(owned: cast[pointer](d))

proc disarm*(g: StreamGuard) =
  ## The connection was handed back to the pool or the stream finished cleanly:
  ## the guard must not close it. Used by backends whose `drain`/`close` do their
  ## own (awaitable) teardown.
  if g != nil: g[].release(run = false)

proc closeNow*(g: StreamGuard) =
  ## Run the teardown now (if still armed) and disarm, so the destructor will not
  ## run it again. Used by the sync backend, whose disposal is synchronous.
  if g != nil: g[].release(run = true)
