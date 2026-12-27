## Timeouts near high(int) on the sync client: big_timeouts_spec.nim.
import unittest
import navi
import ./support_duplex, ./support_ws

const bigBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body

include ./big_timeouts_spec
