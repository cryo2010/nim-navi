## A closed sync client opens no connection; the async clients' twin, which can also be
## closed during a connect, is close_connect_spec.nim.
import unittest
import std/[monotimes, options, strutils, times]
import navi
import navi/backend/openssl_ctx
import ./support_tls, ./support_gate

suite "a closed client, sync":
  teardown: stopLeftovers()

  proc client(): Navi =
    var cfg = initNaviConfig()
    cfg.tls.caFile = testPki().path("ca")
    cfg.retry.limit = 8        # whose delays add up to 25 s
    newNavi(cfg)

  test "it should open no connection":
    let peer = startPeer(pkTls, "valid")
    let api = client()
    api.close()
    let base = "127.0.0.1:" & $peer.port
    let started = getMonoTime()
    expect ClientClosedError: discard api.get("https://" & base & "/")
    expect ClientClosedError: discard api.get("http://" & base & "/")
    expect ClientClosedError: discard api.websocket("wss://" & base & "/")
    expect ClientClosedError: discard api.stream(GET, "https://" & base & "/")
    check (getMonoTime() - started).inMilliseconds < 1500     # nothing was retried
    check peer.accepts == 0
    check cast[TlsContextStore](api.config.tls.contextStore).contextCount == 0
    api.close()
    peer.stop()

  test "an event stream should end instead of reconnecting for good":
    let gate = startGate("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" &
                         "Connection: close\r\nContent-Length: 11\r\n\r\ndata: one\n\n")
    let api = client()
    gate.release()
    let events = api.sse("http://127.0.0.1:" & $gate.port & "/", retryMs = 10,
                         minRetryMs = 10, maxRetryMs = 20)
    check events.next().get.data == "one"
    api.close()
    check events.next().isNone
    events.close()
    check gate.finish().gone

  test "its secrets should still be wiped":
    var cfg = initNaviConfig()
    cfg.tls.password = "hunter2"
    let api = newNavi(cfg)
    api.close()
    api.clearTlsSecrets()
    check api.config.tls.password.len == 0
    check cast[TlsContextStore](api.config.tls.contextStore).contextCount == 0
