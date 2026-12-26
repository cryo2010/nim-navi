## Certificate rejection on the chronos backend; see reject_tls_spec.nim.
import unittest
import pkg/chronos
import std/[os, strutils]
from std/nativesockets import Domain
import navi/backend/chronos as be
import navi/backend/api
import navi/backend/happyeyeballs
import navi/backend/openssl_ctx
import navi/core/response as naviresp
import ./support_tls

const backendName = "chronos"
type HandshakeFailure = IOError

proc dial(host: string, port: int, cfg: TlsConfig, connectMs: int) =
  proc run(host: string, port: int, cfg: TlsConfig, connectMs: int) {.async.} =
    let conn = await be.connect(host, port, true, cfg, ProxyTarget(),
                                connectMs = connectMs)
    await be.close(conn)
  waitFor run(host, port, cfg, connectMs)

include ./reject_tls_spec

suite "address fallback, chronos only":
  teardown: stopLeftovers()

  test "a pin mismatch should not be replaced by a later refused connect":
    if not dualHomed(): skip()
    else:
      let peer = startPeer(pkTls, "valid")
      var cfg = trusting()
      cfg.pinnedKeys = @["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
      let e = failure("localhost", peer.port, cfg)
      check e of ValueError
      check "does not match any pin" in e.msg
      peer.stop()

  test "a cancel during a later address's handshake should stay a cancel":
    if not dualHomed(): skip()
    else:
      # The bad certificate goes on the address dialled first, so the cancel lands while
      # the second one stalls with the rejection already recorded.
      let v6First = firstFamily() == Domain.AF_INET6
      let (v4, v6) =
        if v6First: startPeerPair(pkStall, pkTls, certV6 = "expired")
        else: startPeerPair(pkTls, pkStall, certV4 = "expired")
      let (bad, stalled) = if v6First: (v6, v4) else: (v4, v6)
      let fut = be.connect("localhost", bad.port, true, trusting(), ProxyTarget())
      for _ in 1 .. 1000:
        if stalled.accepts > 0: break
        waitFor sleepAsync(chronos.milliseconds(20))
      check bad.accepts >= 1
      check stalled.accepts >= 1
      check not fut.finished
      waitFor fut.cancelAndWait()
      check fut.cancelled
      v4.stop()
      v6.stop()

  test "a cancel while connecting to a later address should stay a cancel":
    when defined(windows):
      skip()                           # no stalled connect there: see startPeerBesideStall
    else:
      if not dualHomed(): skip()
      else:
        let peer = startPeerBesideStall(firstFamily(), "expired")
        let fut = be.connect("localhost", peer.port, true, trusting(), ProxyTarget())
        for _ in 1 .. 1000:
          if peer.served > 0: break
          waitFor sleepAsync(chronos.milliseconds(20))
        check peer.served > 0          # refused, so the second TCP race comes next
        waitFor sleepAsync(chronos.milliseconds(100))
        check not fut.finished
        waitFor fut.cancelAndWait()
        check fut.cancelled
        peer.stop()
