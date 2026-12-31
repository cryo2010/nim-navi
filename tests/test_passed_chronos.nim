## Responses that another request follows, on the chronos client: passed_spec.nim.
import unittest
import std/[atomics, strutils]
import navi/chronos
import ./support_passed

const passedBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
let noSink: BodySink = proc(data: string): Future[void] {.async.} = discard

include ./passed_spec
