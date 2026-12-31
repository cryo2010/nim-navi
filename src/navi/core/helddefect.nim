## A `Defect` of the caller's own code, on its way through navi.
##
## navi runs sinks and body producers in the middle of an exchange. A bug in one raises a
## `Defect`, which is no `CatchableError`: it would pass all that ends the exchange, and
## leave the connection open for good, or come out of the event loop instead of the call.
## So it travels as a `HeldDefect` as far as the callback's own errors do, and the caller
## gets the `Defect` itself.
##
## Nim links what is raised to the exception that is being handled. Raising the one of the
## two in the `except` of the other would make that a cycle: neither is ever freed, and one
## of them stays the current exception for good. So both are raised after the `except`.

type HeldDefect* = object of CatchableError
  defect: ref Defect

template holdingDefects*(body: untyped) =
  ## For the call of a sink or producer.
  var bug: ref Defect
  try: body
  except Defect as d: bug = d
  if bug != nil: raise (ref HeldDefect)(msg: bug.msg, defect: bug)

proc takeDefect*(e: ref Exception): ref Defect {.raises: [].} =
  ## The `Defect` that `e` holds, for the caller of navi, or nil. `e` lets go of it.
  if e != nil and e of HeldDefect: result = move (ref HeldDefect)(e).defect

proc afterwards*(e: ref CatchableError): ref CatchableError {.raises: [].} =
  ## What later uses of a handle raise once the caller has got `e`: `e`, but not a `Defect`
  ## again, which the caller may still be handling.
  if e of HeldDefect: newException(IOError, "navi: ended by a Defect: " & e.msg) else: e

template releasingDefects*(body: untyped) =
  ## For the outermost step of a call. (Not with `except HeldDefect`: up to 2.2.10 Nim
  ## never frees an exception that has met an `except` with a type in an async proc,
  ## whichever type it is, see nim-lang/Nim#23615. An `HttpError` keeps the whole answer.)
  var bug: ref Defect
  try: body
  except:
    bug = takeDefect(getCurrentException())
    if bug == nil:
      {.cast(raises: [CatchableError]).}: raise
  if bug != nil: raise bug
