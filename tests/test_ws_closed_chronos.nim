## The chronos client after its own close: ws_closed_spec.nim.
import unittest
import std/[os, strutils]
import pkg/chronos
import navi/chronos as navic
from navi/proto/ws import Opcode
import ./support_heirs
import ./support_tls
import ./support_ws

const backendName = "chronos"
template ms(n: int): untyped = n.milliseconds
proc within[T](fut: Future[T], ms: int): Future[T] {.async.} =
  doAssert await withTimeout(fut, ms.milliseconds)
  return fut.read()
proc within(fut: Future[void], ms: int): Future[void] {.async.} =
  doAssert await withTimeout(fut, ms.ms)
template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()

include ./ws_closed_spec
