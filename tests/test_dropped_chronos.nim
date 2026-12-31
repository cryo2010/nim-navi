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

suite "an open that is cancelled (chronos)":
  test "a stream that has opened by then is closed, and not left to the garbage collector":
    scenario:
      let origin = startOrigin(tls = false)
      let api = newApi()
      let before = live.load
      # The cancellation has to come between the end of the open and that of `stream`.
      for i in 1 .. 200:
        let opening = api.stream.get(origin & "/endless")
        for _ in 0 .. i mod 13: await sleepAsync((i * 37 mod 150).microseconds)
        await opening.cancelAndWait()
        if opening.completed: await opening.value.close()
      for _ in 1 .. 300:
        if live.load > before: await nap(10)
      check live.load <= before
      await api.close()
