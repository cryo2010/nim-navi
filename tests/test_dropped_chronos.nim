## Clients that are dropped without `close`, on the chronos client: dropped_spec.nim.
import unittest
import navi/chronos

const droppedBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitWiped run()
template step(name, body: untyped) =
  proc name() {.async.} =
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}: body
proc nap(ms: int) {.async.} = await sleepAsync(ms.milliseconds)

include ./dropped_spec
