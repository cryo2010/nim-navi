## `stream()` with a request body on the chronos client: duplex_spec.nim over http/1.1
## and h2, against the origin in support_duplex.nim.
import unittest
import std/json
import navi/chronos
import ./support_duplex

const
  duplexBackend = "chronos"
  syncClient = false

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
proc nap(ms: int) {.async.} = await sleepAsync(ms.milliseconds)
template chunks(n: int, body: untyped): untyped =
  block:
    var next = 0
    proc(): Future[string] {.async.} =
      if next == n: return ""
      let i {.inject, used.} = next
      inc next
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}: body
      return "chunk " & $i & ";"
template chunks(n: int): untyped =
  chunks(n): discard
template drained(sr: StreamResponse): string =
  block:
    var all = ""
    await sr.drain(proc(c: string) {.async.} = all.add c)
    all

include ./duplex_spec
runLegs()
