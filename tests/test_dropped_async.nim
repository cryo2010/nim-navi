## Clients that are dropped without `close`, on the asyncdispatch client: dropped_spec.nim.
import unittest
import navi/asyncdispatch

const droppedBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}: body
  waitWiped run()
template step(name, body: untyped) =
  proc name() {.async.} =
    {.cast(gcsafe).}: body
proc nap(ms: int): Future[void] = sleepAsync(ms)

include ./dropped_spec
