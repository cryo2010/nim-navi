## Shared spec: a server that sends TLS records without application data faster than they
## are read keeps no timeout from passing and no event loop from turning (#632).
## Instantiated by test_tls_flood*.nim, which import a client and define `backendName`,
## `sync(x)` (await `x`, or just `x`) and, if there is an event loop, `turns()`, the turns
## it has had. Not named `t*`, so the runner does not compile it alone.

from std/os import sleep

proc impatient(connect = 0, read = 0): NaviConfig =
  result = initNaviConfig()
  result.retry.limit = 0
  result.tls.caFile = testPki().path("ca")
  result.timeouts.connect = connect
  result.timeouts.read = read

proc timesOut(api: Navi, url: string): bool =
  try: discard sync api.get(url)
  except TimeoutError: return true
  except CatchableError as e: echo "  got ", e.name, ": ", e.msg

suite "a flood of TLS records without data, " & backendName:
  teardown: stopLeftovers()

  test "one during the handshake should not outlast timeouts.connect":
    let peer = startPeer(pkHelloFlood)
    let api = newNavi(impatient(connect = 200))
    when declared(turns): (let before = turns())
    check api.timesOut("https://127.0.0.1:" & $peer.port & "/")
    when declared(turns): check turns() - before > 3
    sync api.close()
    peer.stop()                         # fails if the client stayed

  test "one from an https proxy should not either":
    let peer = startPeer(pkHelloFlood)
    var cfg = impatient(connect = 200)
    cfg.proxy = "https://localhost:" & $peer.port
    let api = newNavi(cfg)
    check api.timesOut("http://target.invalid/")
    sync api.close()
    peer.stop()

  test "one through an https proxy should not either":
    let peer = startPeer(pkHopFlood, "valid")
    var cfg = impatient(connect = 1000)      # there is a whole handshake first
    cfg.proxy = "https://localhost:" & $peer.port
    let api = newNavi(cfg)
    check api.timesOut("https://target.invalid/")
    sync api.close()
    peer.stop()

  test "a response behind them should arrive, though nothing comes after it":
    # It is in memory by the time that OpenSSL is interrupted, and the socket is empty.
    if not canFloodKeys(): skip()
    else:
      let peer = startPeer(pkHopBurst, "valid")
      var cfg = impatient(read = 5000)
      cfg.proxy = "https://localhost:" & $peer.port
      let api = newNavi(cfg)
      check sync(api.get("https://localhost/")).body == "ok"
      sync api.close()
      peer.stop()

  test "one instead of a response should not outlast timeouts.read":
    if not canFloodKeys(): skip()
    else:
      let peer = startPeer(pkKeyFlood, "valid")
      let api = newNavi(impatient())
      let url = "https://127.0.0.1:" & $peer.port & "/"
      check sync(api.get(url)).body == "ok"
      while peer.requests == 0: sleep(5)        # the flood is ready
      api.config.timeouts.read = 50
      check api.timesOut(url)
      check peer.accepts == 1                   # it came on that connection
      check not peer.floodTaken
      sync api.close()
      peer.stop()
