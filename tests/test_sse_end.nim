## How an event stream ends on the sync client: sse_end_spec.nim.
import unittest
import std/[options, os]
import navi
import ./support_heads
import ./support_heirs
import ./support_ssecut

const
  sseBackend = "sync"

template await(x: untyped): untyped = x
proc nap(ms: int) = os.sleep(ms)
template scenario(body: untyped) =
  block: body

include ./sse_end_spec
