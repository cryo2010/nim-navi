## Shared spec: what is not an http(s) URL is refused before anything is dialled, and the
## rest is sent in a form that a request line can carry.
## Instantiated by test_bad_url*.nim, which import a client and define `backendName` and
## `sync(x)` (await `x`, or just `x`). Not named `t*`, so the runner does not compile it alone.

template refusal(call: untyped): string =
  ## The message of the `UrlError` that `call` raises.
  block:
    var got = "nothing was raised"
    try: discard sync(call)
    except UrlError as e: got = e.msg
    except CatchableError as e: got = $e.name & ": " & e.msg
    got

suite "a URL that is not http(s), " & backendName:
  proc client(): Navi =
    var cfg = initNaviConfig()
    cfg.retry.limit = 6                  # whose delays add up to far more than `promptMs`
    newNavi(cfg)

  test "every call should refuse it before it dials":
    let peer = startHeads(answer(200))
    let api = client()
    let base = "://127.0.0.1:" & $peer.port & "/"
    for scheme in ["ws", "wss", "WSS", "ftp", "file", "httpx"]:
      let url = scheme & base
      let want = "unsupported URL scheme '" & scheme.toLowerAscii & "'"
      check want in refusal(api.get(url))
      check want in refusal(api.stream(GET, url))
      check want in refusal(api.sse(url))
      when compiles(api.parallel(@[url])): check want in refusal(api.parallel(@[url]))
    check "use `websocket`" in refusal(api.get("wss" & base))
    check "unsupported URL scheme 'ftp'" in refusal(api.websocket("ftp" & base))
    check "no scheme" in refusal(api.get("127.0.0.1/x"))
    check "no scheme" in refusal(api.websocket("/x"))
    check "malformed URL host or port" in refusal(
      api.get("http://127.0.0.1:" & $peer.port & ":0/"))
    let split = "http://127.0.0.1:" & $peer.port & "/a\r\nX-Injected: y"
    check refusal(api.get(split)).startsWith("navi: invalid request target")
    check refusal(api.stream(GET, split)).startsWith("navi: invalid request target")
    sync api.close()
    check peer.finish().len == 0

  test "what only navi itself uses should not be exported":
    check not (declared(requireHttp) or declared(parseWsUrl) or declared(accepts) or
               declared(tlsName) or declared(parsePort) or declared(parseSeconds) or
               declared(exchangeOf) or declared(noteStart))

  test "a middleware's URL should be refused as well":
    let peer = startHeads(answer(200))
    let api = client()
    let url = "wss://127.0.0.1:" & $peer.port & "/"
    api.config.middleware.add rewriteTo(url)
    check "unsupported URL scheme 'wss'" in refusal(api.get("http://x.test/"))
    sync api.close()
    check peer.finish().len == 0

  test "a redirect to one should be an error, at once, and not followed":
    for location in ["ftp://127.0.0.1/x", "wss://127.0.0.1/x", "file:///etc/passwd",
                     "javascript:alert(1)", "https:///x", "http://127.0.0.1:0x50/"]:
      checkpoint location
      let peer = startHeads(answer(302, "Location: " & location & "\r\n"))
      let api = client()
      let url = "http://127.0.0.1:" & $peer.port & "/"
      check "URL" in refusal(api.get(url))
      check "URL" in refusal(api.stream(GET, url))
      check "URL" in refusal(api.sse(url))
      sync api.close()
      check peer.finish().len == 3             # one for each: nothing was retried

  test "a host that only ends like a cookie's domain should get no cookie, by any route":
    # `evil.test\.good.test` ends in `.good.test`, but a proxy may read `evil.test/.good.test`.
    const hosts = ["evil.test\\.good.test", "evil.test\\@good.test", "evil.test .good.test",
                   "evil.test%2f.good.test"]
    let setCookie = "Set-Cookie: k=v; Domain=good.test\r\n"
    var replies = @[answer(200, setCookie)]
    for host in hosts:
      for _ in 1 .. 2: replies.add answer(302, "Location: http://" & host & "/\r\n")
    let proxy = startHeads(replies)
    let api = client()
    api.config.proxy = "http://127.0.0.1:" & $proxy.port
    discard sync api.get("http://good.test/")
    for host in hosts:
      checkpoint host
      let url = "http://" & host & "/"
      check "URL" in refusal(api.get(url))
      check "URL" in refusal(api.stream(GET, url))
      check "URL" in refusal(api.sse(url))
      check "URL" in refusal(api.websocket(url))
      when compiles(api.parallel(@[url])): check "URL" in refusal(api.parallel(@[url]))
      check "URL" in refusal(api.get("http://good.test/"))           # which redirects there
      check "URL" in refusal(api.stream(GET, "http://good.test/"))
    sync api.close()
    let heads = proxy.finish()
    check heads.len == replies.len
    for i, head in heads:
      check head.startsWith("GET http://good.test/ HTTP/1.1\r\n")
      check ("cookie: k=v" in head.toLowerAscii) == (i > 0)

  test "a target should be escaped alike in the request, its digest and its redirect":
    const raw = "/a b\x01\xc3\xa9%20?q=1 2"
    const sent = "/a%20b%01%C3%A9%20?q=1%202"
    let challenge = "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\n"
    for streamed in [false, true]:
      let peer = startHeads(answer(401, challenge), answer(302, "Location: " & raw & "\r\n"),
                            answer(200))
      let api = client()
      api.config.auth = digestAuth("u", "p")
      let url = "http://127.0.0.1:" & $peer.port & raw
      if streamed:
        let s = sync api.stream(GET, url)
        check s.status == 200
        sync s.close()
      else:
        check (sync api.get(url)).status == 200
      sync api.close()
      let heads = peer.finish()
      check heads.len == 3
      for head in heads: check head.startsWith("GET " & sent & " HTTP/1.1\r\n")
      check "uri=\"" & sent & "\"" in heads[1]
