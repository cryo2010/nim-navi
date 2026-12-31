## TLS records without data on chronos; see flood_tls_spec.nim.
import unittest
from std/strutils import repeat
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

suite "KeyUpdates that ask for one back, chronos":
  teardown: stopLeftovers()

  test "the answers should not pile up in memory while a write is stuck":
    # The ciphertext goes through memory here: a peer that takes no answer has to wait with
    # its next KeyUpdate, as it has to on the other clients, which write to the socket.
    if not canFloodKeys(): skip()
    else:
      let peer = startPeer(pkAskFlood, "valid")
      var cfg = impatient()
      cfg.timeouts.total = 3000
      let api = newNavi(cfg)
      expect TimeoutError:
        discard waitFor api.post("https://127.0.0.1:" & $peer.port & "/",
                                 body = 'x'.repeat(16 shl 20))
      check not peer.floodTaken
      waitFor api.close()
      peer.stop()
