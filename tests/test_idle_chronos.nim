## The reuse of idle connections on the chronos client: idle_spec.nim against the origin
## in support_idle.nim.
import unittest
import navi/chronos
import ./support_idle

const
  idleBackend = "chronos"
  syncClient = false

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
proc nap(ms: int) {.async.} = await sleepAsync(ms.milliseconds)

include ./idle_spec
