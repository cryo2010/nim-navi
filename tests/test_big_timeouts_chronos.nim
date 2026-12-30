## Timeouts near high(int) on the chronos client: big_timeouts_spec.nim.
import unittest
from std/options import get
import navi/chronos
import ./support_duplex, ./support_ws, ./support_hops

const bigBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()

include ./big_timeouts_spec
