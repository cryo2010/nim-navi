## `stream()` with a request body on the sync client: duplex_spec.nim over http/1.1 and
## h2, against the origin in support_duplex.nim.
import unittest
import std/json
from std/os import sleep
from std/times import epochTime
import navi
import ./support_duplex

const
  duplexBackend = "sync"
  syncClient = true

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body
proc nap(ms: int) = sleep(ms)
template chunks(n: int, body: untyped): BodyProducer =
  block:
    var next = 0
    let p: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
      if next == n: return ""
      let i {.inject, used.} = next
      inc next
      {.cast(raises: [CatchableError]).}: body
      "chunk " & $i & ";"
    p
template chunks(n: int): untyped =
  chunks(n): discard
proc blobs(n: int, chunk: string): BodyProducer =
  var left = n
  result = proc(): string {.closure, raises: [CatchableError].} =
    {.cast(gcsafe).}: pulledAt = epochTime()
    if left > 0:
      dec left
      result = chunk
template drained(sr: StreamResponse): string =
  block:
    var all = ""
    sr.drain(proc(c: string) = all.add c)
    all

include ./duplex_spec
runLegs()
