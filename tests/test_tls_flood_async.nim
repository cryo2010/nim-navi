## TLS records without data on asyncdispatch; see flood_tls_spec.nim.
import unittest
import navi/asyncdispatch
import ./support_tls

const backendName = "asyncdispatch"
template sync(x: untyped): untyped = waitFor x

var ticks = 0
proc tick() {.async.} =
  while true:
    await sleepAsync(1)
    inc ticks
asyncCheck tick()
proc turns(): int = ticks

include ./flood_tls_spec
