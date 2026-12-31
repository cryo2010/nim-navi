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
when defined(naviHttp3) and not defined(js):
  from navi/backend/quic import QuicError, QuicSubmittedError, QuicTlsError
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

proc equalTo(e: ref CatchableError): ref CatchableError =
  ## A new error like `e`, or nil if it is of a type that is not known here.
  template equal(T: typedesc) =
    if e of T and e.name == cstring($T):        # (not of a type that only inherits it)
      return (ref T)(msg: e.msg)
  equal TimeoutError
  equal RequestCancelledError
  equal ClientClosedError
  equal ResponseTooLargeError
  equal HeaderTooLargeError
  equal UnprocessedError
  equal KeepAliveRaceError
  equal WsMessageTooLarge
  equal WsInvalidUtf8
  equal ProtocolError
  equal IOError
  equal ValueError
  when declared(QuicError):
    equal QuicError
    equal QuicTlsError
    equal QuicSubmittedError
  if e of OSError and e.name == "OSError":
    return (ref OSError)(msg: e.msg, errorCode: (ref OSError)(e).errorCode)

proc trim(e: ref CatchableError) =
  ## Cut the trace of `e` back to that of the first `raise`.
  privateAccess(Exception)
  var first = 0
  while first < min(e.trace.len, keptTrace) and e.trace[first].line != reraisedFromBegin:
    inc first
  e.trace.setLen(first)

proc again*(e: ref CatchableError): ref CatchableError {.gcsafe, raises: [].} =
  ## What to raise for the remembered error `e`: itself with nothing but its first trace,
  ## or an equal one while the caller is still handling it. One of a type that is not
  ## known here can only be an `IOError` then, with `e` as its `parent`.
  when defined(js): e        # there each `raise` replaces the trace, and links nothing
  else:
    if handling(e):
      result = equalTo(e)
      if result.isNil: result = (ref IOError)(msg: e.msg)
      result.parent = e
    else:
      e.trim()
      result = e

proc share*(e: ref CatchableError): ref CatchableError {.gcsafe, raises: [].} =
  ## What one of many who wait for the same thing raises for its error `e`: one of its own,
  ## with the first trace of `e`. If all raised `e`, each `raise` on the way to a caller
  ## would add to the one trace, which the next has to go through (#618). One of a type that
  ## is not known here is `again(e)`.
  privateAccess(Exception)
  result = equalTo(e)
  if result.isNil: return e.again
  e.trim()
  result.parent = e.parent
  result.trace = e.trace
