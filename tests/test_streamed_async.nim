## Streamed responses on the asyncdispatch client: streamed_spec.nim.
import unittest
import std/[asyncdispatch, atomics, options]
import navi/asyncdispatch
import ./support_streamed

const streamedBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
template ms(n: int): untyped = n
proc voidSink(): auto =
  proc(data: string): Future[void] {.async.} = discard
proc sinkOf(f: proc(data: string): bool): auto =
  proc(data: string): Future[bool] {.async.} =
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}: return f(data)

include ./streamed_spec
