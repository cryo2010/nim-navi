## Malformed and contradictory h2 responses on the sync client: h2_answer_spec.nim.
import unittest
import std/[atomics, options, os, strutils]
import navi
import ./support_h2answer

const answerBackend = "sync"

template await(x: untyped): untyped = x
template napMs(ms: int) = sleep(ms)
template scenario(body: untyped) =
  block: body

include ./h2_answer_spec
