## Timeouts near high(int) on the chronos client: big_timeouts_spec.nim.
import unittest
import navi/chronos
import ./support_duplex, ./support_ws

const bigBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()

include ./big_timeouts_spec
