## Answers that go wrong on the chronos client: bad_answer_spec.nim against the origin
## in support_idle.nim.
import unittest
import navi/chronos
from navi/backend/chronos as be import nil
import ./support_idle

const badBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()

include ./bad_answer_spec
