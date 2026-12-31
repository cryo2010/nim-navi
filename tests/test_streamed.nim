## Streamed responses on the sync client: streamed_spec.nim.
import unittest
import std/[atomics, importutils, options, os, strutils]
import navi
import ./support_streamed

const streamedBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body
template sinkOf(f: untyped): untyped = f
proc producerOf(f: proc(): string): BodyProducer =
  proc(): string =
    {.cast(gcsafe), cast(raises: [CatchableError]).}: f()

include ./streamed_spec
