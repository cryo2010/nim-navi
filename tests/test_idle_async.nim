## The reuse of idle connections on the asyncdispatch client: idle_spec.nim against the
## origin in support_idle.nim.
import unittest
import navi/asyncdispatch
import ./support_idle

const
  idleBackend = "asyncdispatch"
  syncClient = false

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}: body
  waitFor run()
proc nap(ms: int): Future[void] = sleepAsync(ms)

include ./idle_spec
