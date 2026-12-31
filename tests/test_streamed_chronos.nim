## Streamed responses on the chronos client: streamed_spec.nim.
import unittest
import std/[atomics, importutils, options, os, strutils]
import navi/chronos
import ./support_streamed

const streamedBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
template ms(n: int): untyped = n.milliseconds
proc voidSink(): auto =
  proc(data: string): Future[void] {.async.} = discard
proc sinkOf(f: proc(data: string): bool): auto =
  proc(data: string): Future[bool] {.async.} =
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}: return f(data)
proc producerOf(f: proc(): string): auto =
  proc(): Future[string] {.async.} =
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}: return f()

include ./streamed_spec
