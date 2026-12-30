## Clients that are dropped without `close`, on the sync client: dropped_spec.nim.
import unittest
import std/os
import navi

const droppedBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  proc run() = body
  run()
template step(name, body: untyped) =
  proc name() = body
proc nap(ms: int) = sleep(ms)

include ./dropped_spec
