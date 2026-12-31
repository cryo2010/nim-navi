## How an event stream ends on the asyncdispatch client: sse_end_spec.nim.
import unittest
import std/options
import navi/asyncdispatch
import ./support_heads
import ./support_heirs
import ./support_ssecut

const
  sseBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}: body
  waitFor run()
proc nap(ms: int) {.async.} = await sleepAsync(ms)

include ./sse_end_spec
