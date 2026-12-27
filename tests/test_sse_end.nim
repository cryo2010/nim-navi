## How an event stream ends on the sync client: sse_end_spec.nim.
import unittest
import std/options
import navi
import ./support_heirs
import ./support_ssecut

const
  sseBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body

include ./sse_end_spec
