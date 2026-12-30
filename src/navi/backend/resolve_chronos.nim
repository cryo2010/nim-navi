## `resolver` for chronos.

import pkg/chronos
import ./resolver
export resolver.Found
when compileOption("threads"):
  import pkg/chronos/threadsync

proc lookUpChronos*(host: string): Future[Found] {.async: (raises: [CancelledError]).} =
  ## The addresses of `host`. Fails only when cancelled, so that no exception is raised
  ## through one async proc more than needed (see quic_chronos).
  if lookupAtOnce(host, result): return
  when compileOption("threads"):
    let arrived = ThreadSignalPtr.new().valueOr:
      result.why = error
      return
    var ticket: ptr Ticket
    try:
      ticket = startLookup(host, (proc(arg: pointer) {.nimcall, gcsafe, raises: [].} =
        discard fireSync(cast[ThreadSignalPtr](arg))), arrived)
      await arrived.wait()
      let answered = ticket
      ticket = nil
      result = takeFound(answered)
    except CancelledError as e: raise e
    except CatchableError as e: result.why = e.msg
    finally:
      if ticket != nil: drop(ticket)
      discard arrived.close()
