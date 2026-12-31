## Malformed and contradictory h2 responses on the asyncdispatch client: h2_answer_spec.nim.
import unittest
import std/[atomics, options, strutils]
import navi/asyncdispatch
import ./support_h2answer

const answerBackend = "asyncdispatch"

template napMs(ms: int): untyped = sleepAsync(ms)
template scenario(body: untyped) =
  proc run() {.async.} = body
  waitFor run()

include ./h2_answer_spec
