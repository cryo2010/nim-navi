## The reuse of idle connections on the sync client: idle_spec.nim against the origin in
## support_idle.nim.
import unittest
import std/os
import navi
import ./support_idle

const
  idleBackend = "sync"
  syncClient = true

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body
proc nap(ms: int) = sleep(ms)

include ./idle_spec
