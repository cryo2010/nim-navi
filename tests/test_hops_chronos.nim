## Deadlines across the requests of one call, on the chronos client: hops_spec.nim.
import unittest
import std/[monotimes, options, strutils, atomics]
from std/times import inMilliseconds
import navi/chronos
import ./support_hops

const hopsBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()

proc asking(ctx: NaviContext): Future[void] {.async.} =
  for _ in 0 .. 4:
    try: await ctx.next()
    except TimeoutError: discard
  await ctx.next()

include ./hops_spec
