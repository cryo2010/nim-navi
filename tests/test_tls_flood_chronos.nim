## TLS records without data on chronos; see flood_tls_spec.nim.
import unittest
import navi/chronos
import ./support_tls

const backendName = "chronos"
template sync(x: untyped): untyped = waitFor x

var ticks = 0
proc tick() {.async: (raises: []).} =
  while true:
    await noCancel sleepAsync(1.milliseconds)
    inc ticks
asyncSpawn tick()
proc turns(): int = ticks

include ./flood_tls_spec
