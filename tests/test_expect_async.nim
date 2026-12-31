## When a request body is sent, on the asyncdispatch client: expect_spec.nim.
import unittest
import std/atomics
import navi/asyncdispatch
import ./support_expect

const expectBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} = body
  waitFor run()
template sinkInto(s: var string): untyped =
  BodySink(proc(c: string): Future[void] {.async.} = s.add c)

include ./expect_spec
