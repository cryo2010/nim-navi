## When a request body is sent, on the sync client: expect_spec.nim.
import unittest
import std/atomics
import navi
import ./support_expect

const expectBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body
template sinkInto(s: var string): untyped =
  (proc(c: string) = s.add c)

include ./expect_spec
