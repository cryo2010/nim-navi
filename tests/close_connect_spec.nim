## Shared spec: closing a client gives up its connects. Instantiated by
## test_close_connect_async.nim and test_close_connect_chronos.nim, which import their own
## backend as `be` and client, and define `backendName`, `pause(ms)`, and `within(fut, ms)`
## (whether `fut` finished in time). Not named `t*`, so the runner does not compile it alone.
##
## On chronos such a connect used the shared SSL_CTX after `close` had freed it; on
## asyncdispatch it built a new one that nothing freed.

const
  promptMs = 1500       ## far below any timeout set here, and enough for a slow runner
  tunnelOk = "HTTP/1.1 200 OK\r\n\r\n"

proc trusting(): TlsConfig =
  result = defaultTls()
  result.caFile = testPki().path("ca")
  result.contextStore = newTlsCtxStore(result)
  result.sessionCache = newTlsStore(result)

proc shut(cfg: TlsConfig) =
  ## What `Navi.close` does to a connect, in the same order.
  closeLifetime(cfg.contextStore)
  closeTlsStore(cfg.sessionCache)
  closeTlsCtxStore(cfg.contextStore)

proc contexts(cfg: TlsConfig): int = cast[TlsContextStore](cfg.contextStore).contextCount

template waitUntil(cond: untyped) =
  for _ in 1 .. 1000:
    if cond: break
    pause(5)
  check cond

proc closing(store: RootRef): CertVerifyProc =
  result = proc(leafDer: string): bool =
    closeLifetime(store)
    true

template refused(fut: untyped): bool =
  ## Whether `fut` fails, promptly, because the client is closed.
  if not within(fut, promptMs): (echo "  still pending"; false)
  else:
    var e: ref CatchableError
    try: discard waitFor fut
    except CatchableError as err: e = err
    if not (e of ClientClosedError): echo "  got ", (if e.isNil: "a result" else: e.msg)
    e of ClientClosedError

proc proxyAt(port: int): ProxyTarget =
  ProxyTarget(kind: pkHttp, host: "127.0.0.1", port: port)

suite "closing a client during a connect, " & backendName:
  teardown: stopLeftovers()

  test "a connect waiting in a TLS handshake should fail at once":
    for connectMs in [0, 60_000]:
      let peer = startPeer(pkStall)
      let cfg = trusting()
      let fut = be.connect("127.0.0.1", peer.port, true, cfg, ProxyTarget(),
                           connectMs = connectMs)
      waitUntil peer.accepts == 1
      check not fut.finished
      cfg.shut()
      check fut.refused
      check cfg.contexts == 0
      peer.stop()

  test "a connect waiting for a proxy should not go on to the target":
    # The TLS context was fetched before the wait and used after it.
    for connectMs in [0, 60_000]:
      let gate = startGate(tunnelOk)
      let cfg = trusting()
      let fut = be.connect("target.invalid", 443, true, cfg, proxyAt(gate.port),
                           connectMs = connectMs)
      waitUntil gate.holding
      cfg.shut()
      gate.release()
      check fut.refused
      pause(100)
      let (gone, extra) = gate.finish()
      check gone
      check extra == 0             # no ClientHello for the target
      check cfg.contexts == 0

  test "a plain http connect should be given up as well":
    let gate = startGate(tunnelOk)
    let cfg = trusting()
    var proxy = proxyAt(gate.port)
    proxy.alwaysTunnel = true
    let fut = be.connect("target.invalid", 80, false, cfg, proxy)
    waitUntil gate.holding
    cfg.shut()
    check fut.refused
    check gate.finish().gone

  test "no further address should be dialled":
    if not (hasIpv6Loopback() and lookUp("localhost").ips.len >= 2): skip()
    else:
      let first = if ':' in lookUp("localhost").ips[0]: Domain.AF_INET6
                  else: Domain.AF_INET
      let second = startPeerBesideStall(otherFamily(first), "valid")
      let cfg = trusting()
      let fut = be.connect("localhost", second.port, true, cfg, ProxyTarget())
      pause(50)                    # less than the 250 ms before the second address
      check not fut.finished
      cfg.shut()
      check fut.refused
      pause(600)
      check second.accepts == 0
      second.stop()

  test "a connect that finishes as the client closes should be disposed of":
    # The verify callback runs in the last step of the connect, with nothing to await
    # after it.
    let peer = startPeer(pkTls, "valid")
    var cfg = trusting()
    cfg.verifyCallback = closing(cfg.contextStore)
    let fut = be.connect("127.0.0.1", peer.port, true, cfg, ProxyTarget())
    check fut.refused
    waitUntil peer.served == 1     # it hung up
    cfg.shut()
    peer.stop()

  test "a connect that has finished should not be touched":
    let peer = startPeer(pkTls, "valid")
    let cfg = trusting()
    let conn = waitFor be.connect("127.0.0.1", peer.port, true, cfg, ProxyTarget())
    cfg.shut()                     # frees the context; the connection has its own hold
    check (waitFor conn.recvSome()) == "."
    waitFor be.close(conn)
    peer.stop()

  test "a caller's own failures should still be reported as such":
    let peer = startPeer(pkStall)
    let cfg = trusting()
    let fut = be.connect("127.0.0.1", peer.port, true, cfg, ProxyTarget(), connectMs = 100)
    expect naviresp.TimeoutError: discard waitFor fut
    cfg.shut()
    peer.stop()

suite "a closed client, " & backendName:
  teardown: stopLeftovers()

  proc client(): Navi =
    var cfg = initNaviConfig()
    cfg.tls.caFile = testPki().path("ca")
    cfg.retry.limit = 8        # whose delays add up to far more than `promptMs`
    newNavi(cfg)

  test "it should open no connection":
    let peer = startPeer(pkTls, "valid")
    let api = client()
    waitFor api.close()
    let base = "127.0.0.1:" & $peer.port
    check api.get("https://" & base & "/").refused
    check api.get("http://" & base & "/").refused
    check api.websocket("wss://" & base & "/").refused
    check peer.accepts == 0
    waitFor api.close()            # and closing it twice is fine
    peer.stop()

  test "close should not wait for a connect, and the request should not be retried":
    let peer = startPeer(pkStall)
    let api = client()
    let url = "https://127.0.0.1:" & $peer.port & "/"
    let request = api.get(url)               # over h2: `close` awaits this connect
    let ws = api.websocket("wss" & url[5 .. ^1])       # and knows nothing of this one
    waitUntil peer.accepts == 2
    let closed = api.close()
    check within(closed, promptMs)
    check request.refused
    check ws.refused
    check peer.accepts == 2
    peer.stop()

  test "a verify callback with a bug should fail the requests, not repeat the connect":
    # Its `Defect` ended nothing on asyncdispatch: the request connected again and again,
    # and each time left a socket and a TLS session behind (#506).
    let peer = startPeer(pkTls, "valid")
    let api = client()
    api.config.retry.limit = 0
    api.config.tls.verifyCallback = proc(leafDer: string): bool =
      let at = leafDer.len + 1
      leafDer[at] == 'x'
    let url = "https://127.0.0.1:" & $peer.port & "/"
    let first = api.get(url)
    let early = first.finished               # so that there was nothing to share any more
    let requests = @[first, api.get(url)]
    for request in requests:
      var got = "nothing within " & $promptMs & " ms"
      if within(request, promptMs):
        try: discard waitFor request
        except CatchableError as e: got = e.msg
      check "the verify callback failed: index" in got
    check peer.accepts == (if early: 2 else: 1)
    waitFor api.close()
    peer.stop()

  test "requests that share a connect should all end, and none connect again":
    let peer = startPeer(pkStall)
    let api = client()
    let url = "https://127.0.0.1:" & $peer.port & "/"
    let first = api.get(url)
    let second = api.get(url)
    let streamed = api.stream(GET, url)
    waitUntil peer.accepts == 1
    check within(api.close(), promptMs)
    check first.refused
    check second.refused
    check streamed.refused
    check peer.accepts == 1
    peer.stop()

  test "a request that is cancelled as the client closes should say so":
    for closeFirst in [false, true]:
      let peer = startPeer(pkStall)
      let api = client()
      let token = newCancelToken()
      let request = api.get("https://127.0.0.1:" & $peer.port & "/", cancel = token)
      waitUntil peer.accepts == 1
      var closed: Future[void]
      if closeFirst: closed = api.close()
      token.cancel()
      if not closeFirst: closed = api.close()
      expect RequestCancelledError: discard waitFor request
      check within(closed, promptMs)
      peer.stop()

  test "a request that outlives the client should not leave its connection behind":
    let gate = startGate("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    let api = client()
    let request = api.get("http://127.0.0.1:" & $gate.port & "/")
    waitUntil gate.holding
    waitFor api.close()
    gate.release()
    check (waitFor request).body == "ok"
    check gate.finish().gone       # not put back into the pool nobody will drain

  test "an event stream should end instead of reconnecting for good":
    let gate = startGate("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" &
                         "Connection: close\r\nContent-Length: 11\r\n\r\ndata: one\n\n")
    let api = client()
    gate.release()
    let events = waitFor api.sse("http://127.0.0.1:" & $gate.port & "/", retryMs = 10,
                                 minRetryMs = 10, maxRetryMs = 20)
    check (waitFor events.next()).get.data == "one"
    waitFor api.close()
    let next = events.next()
    check within(next, promptMs)
    if next.finished: check (waitFor next).isNone
    waitFor events.close()
    check gate.finish().gone

  test "its secrets should still be wiped":
    var cfg = initNaviConfig()
    cfg.tls.password = "hunter2"
    cfg.tls.caFile = testPki().path("ca")
    let api = newNavi(cfg)
    waitFor api.close()
    api.clearTlsSecrets()
    check api.config.tls.password.len == 0
    check api.config.tls.contexts == 0
