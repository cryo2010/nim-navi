## `idleConnTimeout` on the chronos client: idle_timeout_spec.nim.
import unittest
import navi/chronos

const idleBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
template step(name, body: untyped) =
  proc name() {.async.} =
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}: body
proc nap(ms: int) {.async.} = await sleepAsync(ms.milliseconds)

include ./idle_timeout_spec
