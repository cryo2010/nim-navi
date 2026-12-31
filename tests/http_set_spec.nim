## Shared spec: no request goes out over a protocol that `config.http` does not allow (#636).
## Instantiated by test_http_set*.nim, which import a client and define `backendName` and
## `sync(x)` (await `x`, or just `x`). Not named `t*`, so the runner does not compile it alone.

template refused(call: untyped): bool =
  ## Whether `call` raises a `ProtocolError`.
  block:
    var got = false
    try: discard sync(call)
    except ProtocolError: got = true
    except CatchableError as e: echo "  got ", e.name, ": ", e.msg
    got

proc only(http: set[HttpVersion]): Navi =
  var cfg = initNaviConfig()
  cfg.http = http
  cfg.retry.limit = 3                       # which must not dial again
  cfg.tls.caFile = testPki().path("ca")
  newNavi(cfg)

template eachCallRefused(api: Navi, url: string) =
  check refused(api.get(url))
  check refused(api.stream(GET, url))
  check refused(api.sse(url))
  when compiles(api.parallel(@[url])): check refused(api.parallel(@[url, url]))

suite "a set that the server does not speak, " & backendName:
  teardown: stopLeftovers()

  test "an http:// URL should not be dialled without H1":
    let peer = startHeads(answer(200))
    let url = "http://127.0.0.1:" & $peer.port & "/"
    for http in [{H2}, {H2, H3}, {H3}]:
      let api = only(http)
      eachCallRefused(api, url)
      sync api.close()
    check peer.finish().len == 0

  test "a server without h2 should not get a request that must take h2":
    let peer = startPeer(pkHttp, "valid")
    let url = "https://127.0.0.1:" & $peer.port & "/"
    let api = only({H2})
    check refused(api.get(url))
    check peer.accepts == 1                 # the same server would say the same again
    eachCallRefused(api, url)
    when compiles(sync(api.get(url)) is Response) and backendName != "sync":
      var burst = @[api.get(url), api.get(url), api.get(url)]
      for one in burst: check refused(one)  # they share one connect
    sync api.close()
    check peer.requests == 0
    peer.stop()

  test "a set that has it should be served":
    let peer = startPeer(pkHttp, "valid")
    let url = "https://127.0.0.1:" & $peer.port & "/"
    for http in [{}, {H1}, {H1, H2}, {H3}]:
      let api = only(http)
      check sync(api.get(url)).body == "ok"
      sync api.close()
    peer.stop()

  test "a pooled connection should not be used against a set that was changed":
    let peer = startPeer(pkHttp, "valid")
    let url = "https://127.0.0.1:" & $peer.port & "/"
    let api = only({H1, H2})
    check sync(api.get(url)).body == "ok"
    api.config.http = {H2}
    eachCallRefused(api, url)
    check peer.requests == 1
    api.config.http = {H1}
    check sync(api.get(url)).body == "ok"
    sync api.close()
    peer.stop()

  when backendName != "sync":
    test "requests that share a connect should each go by their own set":
      for (first, then) in [({H1, H2}, {H2}), ({H2}, {H1, H2})]:
        let peer = startPeer(pkHttp, "valid")
        let url = "https://127.0.0.1:" & $peer.port & "/"
        let api = only(first)
        let one = api.get(url)
        api.config.http = then
        let two = api.get(url)                # joins the connect of `one`
        let (served, not2) = if H1 in first: (one, two) else: (two, one)
        check refused(not2)
        check sync(served).body == "ok"
        check peer.requests == 1
        sync api.close()
        peer.stop()
