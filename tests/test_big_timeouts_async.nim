## Timeouts near high(int) on the asyncdispatch client: big_timeouts_spec.nim.
import unittest
import navi/asyncdispatch
import ./support_duplex, ./support_ws

const bigBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} = body
  waitFor run()

include ./big_timeouts_spec
