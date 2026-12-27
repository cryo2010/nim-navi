## Closing a client during a connect, on chronos; see close_connect_spec.nim.
import unittest
import std/[options, strutils]
from std/nativesockets import Domain
import navi/chronos
import navi/backend/chronos as be
import navi/backend/[happyeyeballs, openssl_ctx, tls_store]
import navi/core/cancel
import navi/core/response as naviresp
import ./support_tls, ./support_gate

const backendName = "chronos"
proc pause(ms: int) = waitFor sleepAsync(ms.milliseconds)
proc within[T](fut: Future[T], ms: int): bool =
  ## Without `withTimeout`, which would cancel `fut`.
  discard waitFor race(FutureBase(fut), FutureBase(sleepAsync(ms.milliseconds)))
  fut.finished

include ./close_connect_spec

suite "cancelling a connect, chronos":
  teardown: stopLeftovers()

  test "a caller's cancel should win over the client closing at the same moment":
    for connectMs in [0, 60_000]:
      for closeFirst in [false, true]:
        let peer = startPeer(pkStall)
        let cfg = trusting()
        let fut = be.connect("127.0.0.1", peer.port, true, cfg, ProxyTarget(),
                             connectMs = connectMs)
        waitUntil peer.accepts == 1
        if closeFirst: closeLifetime(cfg.contextStore)
        fut.cancelSoon()
        if not closeFirst: closeLifetime(cfg.contextStore)
        check within(fut, promptMs)
        check fut.cancelled
        cfg.shut()
        peer.stop()
