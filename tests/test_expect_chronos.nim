## When a request body is sent, on the chronos client: expect_spec.nim.
import unittest
import std/atomics
import navi/chronos
import ./support_expect

const expectBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
template sinkInto(s: var string): untyped =
  BodySink(proc(c: string): Future[void] {.async.} = s.add c)

include ./expect_spec
