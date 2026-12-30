## Streamed responses on the sync client: streamed_spec.nim.
import unittest
import std/[atomics, options]
import navi
import ./support_streamed

const streamedBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body
template sinkOf(f: untyped): untyped = f

include ./streamed_spec
