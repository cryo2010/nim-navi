## Certificate rejection on the asyncdispatch backend; see reject_tls_spec.nim.
import unittest
import std/[asyncdispatch, nativesockets, os, strutils]
import navi/backend/asyncdispatch as be
import navi/backend/api
import navi/backend/[happyeyeballs, resolver]
import navi/backend/openssl_ctx
import navi/core/response as naviresp
import ./support_tls

const backendName = "asyncdispatch"
type HandshakeFailure = ValueError

proc dial(host: string, port: int, cfg: TlsConfig, connectMs: int,
          proxy = ProxyTarget()) =
  proc run() {.async.} =
    let conn = await be.connect(host, port, not proxy.isSet, cfg, proxy,
                                connectMs = connectMs)
    await be.close(conn)
  waitFor run()

include ./reject_tls_spec

suite "address fallback, asyncdispatch only":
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
