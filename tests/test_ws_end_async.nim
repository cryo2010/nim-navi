## The end of a WebSocket, on asyncdispatch; see ws_end_spec.nim.
import unittest
import std/strutils
import std/asyncdispatch
import navi/asyncdispatch
import ./support_ws

const backendName = "asyncdispatch"
proc within[T](fut: Future[T], ms: int): Future[T] {.async.} =
  doAssert await withTimeout(fut, ms)
  return fut.read()

include ./ws_end_spec
