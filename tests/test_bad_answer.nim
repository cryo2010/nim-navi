## Answers that go wrong on the sync client: bad_answer_spec.nim against the origin in
## support_idle.nim.
import unittest
import navi
import ./support_idle

const badBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body

include ./bad_answer_spec
