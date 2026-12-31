## A `Defect` of the caller's own code, on its way through navi.
##
## navi runs sinks and body producers in the middle of an exchange. A bug in one raises a
## `Defect`, which is no `CatchableError`: it would pass all that ends the exchange, and
## leave the connection open for good, or come out of the event loop instead of the call.
## So it travels as a `HeldDefect` as far as the callback's own errors do, and the caller
## gets the `Defect` itself.

type HeldDefect* = object of CatchableError
  defect: ref Defect

template holdingDefects*(body: untyped) =
  ## For the call of a sink or producer.
  try: body
  except Defect as d: raise (ref HeldDefect)(msg: d.msg, defect: d)

proc releaseDefect*(e: ref Exception) {.raises: [].} =
  ## Raise the `Defect` that `e` holds, if it does.
  if e != nil and e of HeldDefect: raise (ref HeldDefect)(e).defect

template releasingDefects*(body: untyped) =
  ## For the outermost step of a call. (Not with `except HeldDefect`: up to 2.2.10 Nim
  ## never frees an exception that has met an `except` with a type in an async proc,
  ## whichever type it is, see nim-lang/Nim#23615. An `HttpError` keeps the whole answer.)
  try: body
  except:
    {.cast(raises: [CatchableError]).}:
      releaseDefect(getCurrentException())
      raise
