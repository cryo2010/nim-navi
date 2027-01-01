## The client of navi/chronos against a scripted server. See clientscript.nim.
import navi/chronos

proc prepareLoop() = discard getThreadDispatcher()

proc pauseMs(ms: int): Future[void] = sleepAsync(ms.milliseconds)

proc turnLoop(ms: int) =
  ## `poll` waits for an event, so there has to be one. An interval of 0 ends within the
  ## same turn.
  waitFor sleepAsync(ms.milliseconds)

include ./clientscript
