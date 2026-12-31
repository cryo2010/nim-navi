## How an event stream ends on the chronos client: sse_end_spec.nim.
import unittest
import std/[importutils, options]
import navi/chronos {.all.}
import ./support_heads
import ./support_heirs
import ./support_ssecut

const
  sseBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
proc nap(ms: int) {.async.} = await sleepAsync(ms.milliseconds)

include ./sse_end_spec

privateAccess(SseStream)

suite "a cancelled next (chronos)":
  test "it ends while it waits for a read that was given up (#649)":
    scenario:
      let api = newNavi()
      let s = await api.sse(sseBase & "/silent", idleTimeoutMs = 50)
      check (await s.next()).get.data == "one"
      let slow = newFuture[string]()        # one that takes its time to end
      s.reading = slow
      let pending = s.next()
      while s.reading != nil: await nap(1)
      await nap(50)     # the connection is closed by now
      check not pending.finished
      pending.cancelSoon()
      for _ in 1 .. 200:
        if not pending.finished: await nap(10)
      check pending.cancelled
      if not pending.finished: await pending.cancelAndWait()
      slow.complete("")
      check (await s.next()).get.data == "one"       # it connects again
      await s.close()
      await api.close()
