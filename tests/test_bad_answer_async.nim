## Answers that go wrong on the asyncdispatch client: bad_answer_spec.nim against the
## origin in support_idle.nim.
import unittest
import navi/asyncdispatch
import ./support_idle

const badBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}: body
  waitFor run()

include ./bad_answer_spec
