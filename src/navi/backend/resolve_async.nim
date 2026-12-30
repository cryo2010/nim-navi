## `resolver` for asyncdispatch.

import std/asyncdispatch
import ./resolver
export resolver.Found

proc lookUpAsync*(host: string, gaveUp: Future[void]): Future[Found] =
  ## The addresses of `host`. Completes with none as soon as `gaveUp` does. Never fails,
  ## so that a caller loses no exception on the way (see quic_async).
  let answered = newFuture[Found]("navi.lookUp")
  result = answered
  var found: Found
  if lookupAtOnce(host, found):
    answered.complete(found)
    return
  when compileOption("threads"):
    var arrived: AsyncEvent
    var ticket: ptr Ticket
    try:
      arrived = newAsyncEvent()
      try:
        addEvent(arrived, proc(_: AsyncFD): bool =
          if not answered.finished: answered.complete(takeFound(ticket))
          callSoon(proc() {.gcsafe.} = close(arrived))   # std is not done with it yet
          true)
      except CatchableError:
        close(arrived)
        raise
      try:
        ticket = startLookup(host, (proc(arg: pointer) {.nimcall, gcsafe, raises: [].} =
          try: trigger(cast[AsyncEvent](arg))
          except CatchableError: discard), cast[pointer](arrived))
      except CatchableError as e:
        answered.complete((ips: @[], why: e.msg))
        trigger(arrived)                    # which closes it
        return
    except CatchableError as e:
      if not answered.finished: answered.complete((ips: @[], why: e.msg))
      return
    if gaveUp != nil:
      gaveUp.addCallback(proc() {.gcsafe.} =
        if answered.finished: return
        let unanswered = drop(ticket)
        var none: Found             # Nim 2.2.10 writes to a constant that is a `sink`
        none.why = "the connect was given up"
        answered.complete(none)
        # Once only: std posts a packet for each time, all with the same memory, which it
        # frees with the first.
        if unanswered: trigger(arrived))
