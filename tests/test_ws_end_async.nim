## The end of a WebSocket, on asyncdispatch; see ws_end_spec.nim.
import unittest
import std/[heapqueue, os, sequtils, strutils]
import std/asyncdispatch
import navi/asyncdispatch
import ./support_tls
import ./support_ws
import ./support_wspeer

const backendName = "asyncdispatch"
proc within[T](fut: Future[T], ms: int): Future[T] {.async.} =
  doAssert await withTimeout(fut, ms)
  return fut.read()

proc pause(ms: int): Future[void] = sleepAsync(ms)
proc pendingTimers(): int = getGlobalDispatcher().timers.len

include ./ws_end_spec
