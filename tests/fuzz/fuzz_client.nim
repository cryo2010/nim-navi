## The client of navi/asyncdispatch against a scripted server. See clientscript.nim.
import std/asyncdispatch
import navi/asyncdispatch

proc prepareLoop() = discard getGlobalDispatcher()

proc turnLoop(ms: int) =
  if hasPendingOperations(): poll(ms)

proc pauseMs(ms: int): Future[void] = sleepAsync(ms)

include ./clientscript
