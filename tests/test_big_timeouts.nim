## Timeouts near high(int) on the sync client: big_timeouts_spec.nim.
import unittest
from std/options import get
import navi
import ./support_duplex, ./support_ws, ./support_hops

const bigBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body

include ./big_timeouts_spec
