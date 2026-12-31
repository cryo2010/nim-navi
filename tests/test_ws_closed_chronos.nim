## The chronos client after its own close: ws_closed_spec.nim.
import unittest
import std/[importutils, monotimes, nativesockets, os, sequtils, strutils]
from std/times import inMilliseconds
import pkg/chronos
import navi/chronos as navic
import navi/backend/chronos as be
from navi/core/response import nil
from navi/proto/ws import Opcode, encodeFrame, closePayload, maxFramePayload
import ./support_heirs
import ./support_port
import ./support_tls
import ./support_ws
import ./support_wspeer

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
include ./ws_empty_spec
include ./ws_wire_spec
