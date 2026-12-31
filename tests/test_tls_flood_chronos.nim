## TLS records without data on chronos; see flood_tls_spec.nim.
import unittest
import std/importutils
from std/nativesockets import setSockOptInt, SocketHandle, SOL_SOCKET
from std/openssl import bioCtrlPending
from std/strutils import repeat
import navi/chronos
from navi/backend/chronos as backend import Conn, connect
from navi/backend/chronos_tls import ChronosTls, readSome, write, close
from navi/backend/api import ProxyTarget
import ./support_tls
when defined(windows):
  const SO_SNDBUF = 0x1001            # winlean lacks it
else:
  from std/posix import SO_SNDBUF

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
    # What counts is what the connection holds, not how much of the flood has left the
    # peer: a system may take that whole (Windows does with one large write).
    if not canFloodKeys(): skip()
    else:
      privateAccess(Conn)
      privateAccess(ChronosTls)
      let peer = startPeer(pkAskFlood, "valid")
      let conn = waitFor connect("127.0.0.1", peer.port, true, impatient().tls,
                                 default(ProxyTarget))
      # Or the system would take the body, and the answers after it, for a long time.
      SocketHandle(conn.transport.fd).setSockOptInt(SOL_SOCKET.int, SO_SNDBUF.int, 16384)
      let writing = conn.tls.write('x'.repeat(16 shl 20))
      let reading = conn.tls.readSome()
      var held, full = 0
      for _ in 1 .. 15_000:
        if full > 500 or reading.finished: break
        waitFor sleepAsync(1.milliseconds)
        held = max(held, bioCtrlPending(conn.tls.wbio).int)
        if held > 65536: inc full        # the limit; from here on nothing more is read
      check full > 0                     # else it has not been put to the test
      check held < 2 * 65536             # all of the answers would be 1 MB
      check not reading.finished
      check not writing.finished
      waitFor conn.tls.close()
      expect IOError: waitFor writing
      waitFor reading.cancelAndWait()
      peer.stop()
