## How an event stream ends on the chronos client: sse_end_spec.nim.
import unittest
import std/options
import navi/chronos
import ./support_heads
import ./support_heirs
import ./support_ssecut

const
  sseBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
proc nap(ms: int) {.async.} = await sleepAsync(ms.milliseconds)

include ./sse_end_spec
