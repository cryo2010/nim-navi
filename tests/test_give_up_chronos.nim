## Slow peers and abandoned requests, on chronos; see give_up_spec.nim.
import unittest
import std/[options, strutils]
import navi/chronos
import navi/core/[cancel, request]
import navi/core/response as naviresp
import ./support_gate, ./support_reader

const backendName = "chronos"
proc pause(ms: int) = waitFor sleepAsync(ms.milliseconds)
proc within[T](fut: Future[T], ms: int): bool =
  discard waitFor race(FutureBase(fut), FutureBase(sleepAsync(ms.milliseconds)))
  fut.finished

include ./give_up_spec
