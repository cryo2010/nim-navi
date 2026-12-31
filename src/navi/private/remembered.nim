## Raising an error that a handle remembers: a stream or a WebSocket that has failed raises
## the same one from every later read.
##
## Raising the same object again and again has two costs. Every `raise` appends the
## current stack to the object's trace, so without a limit a loop of failing reads gets
## slower with each round (and asyncdispatch prints the whole trace into the message). And
## `raise` links the object to the exception being handled at the time. If that is the
## object itself, because the caller reads again in its `except`, the link is a cycle: the
## object is never freed and never stops being the current exception.

import std/importutils
import navi/core/[cancel, response]
import navi/proto/ws
from system/stacktraces import reraisedFromBegin

const keptTrace = 64
  ## Entries of the first trace to keep. A release build has no marker between traces.

proc handling(e: ref CatchableError): bool =
  ## Whether an `except` that is under way has caught `e`.
  privateAccess(Exception)
  var at = getCurrentException()
  for _ in 0 ..< 1000:         # the caller may have made a cycle with a `raise` of its own
    if at == nil: break
    if at == e: return true
    at = at.up

proc again*(e: ref CatchableError): ref CatchableError {.gcsafe, raises: [].} =
  ## What to raise for the remembered error `e`: itself with nothing but its first trace,
  ## or an equal one while the caller is still handling it. One of a type that is not
  ## known here can only be an `IOError` then, with `e` as its `parent`.
  when defined(js): e        # there each `raise` replaces the trace, and links nothing
  else:
    if handling(e):
      template equal(T: typedesc) =
        if e of T and e.name == cstring($T):      # (not of a type that only inherits it)
          return (ref T)(msg: e.msg, parent: e)
      equal TimeoutError
      equal RequestCancelledError
      equal ClientClosedError
      equal ResponseTooLargeError
      equal HeaderTooLargeError
      equal KeepAliveRaceError
      equal UnprocessedError
      equal WsMessageTooLarge
      equal WsInvalidUtf8
      equal ProtocolError
      equal IOError
      equal ValueError
      if e of OSError and e.name == "OSError":
        return (ref OSError)(msg: e.msg, parent: e, errorCode: (ref OSError)(e).errorCode)
      return (ref IOError)(msg: e.msg, parent: e)
    var first = 0
    while first < min(e.trace.len, keptTrace) and e.trace[first].line != reraisedFromBegin:
      inc first
    e.trace.setLen(first)
    e
