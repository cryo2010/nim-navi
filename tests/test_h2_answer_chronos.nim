## Malformed and contradictory h2 responses on the chronos client: h2_answer_spec.nim.
import unittest
import std/[atomics, options, strutils]
import navi/chronos
import ./support_h2answer

const answerBackend = "chronos"

template napMs(ms: int): untyped = sleepAsync(ms.milliseconds)
template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()

include ./h2_answer_spec
