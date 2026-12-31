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

suite "sync closures":
  test "a sink and a body producer may use the client (#665)":
    let api = newApi()
    let url = origins[0] & "/"
    var got = ""
    discard api.get(url, sink = proc(data: string) = got.add api.get(url).body)
    discard api.request(GET, url, sink = proc(data: string): bool =
      got.add api.stream.get(url).readChunk()
      true)
    var left = 1
    # Not `url`: that answers before it has the body, which may then not be asked for.
    discard api.post(url & "whole", proc(): string =
      if left > 0:
        dec left
        result = api.get(url).body)
    check got == "okok"
    check left == 0
    api.close()
