## Shared spec: what is not an http(s) URL is refused before anything is dialled.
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
    check "invalid URL port" in refusal(api.get("http://127.0.0.1:" & $peer.port & ":0/"))
    sync api.close()
    check peer.finish().len == 0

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
      let started = getMonoTime()
      check "URL" in refusal(api.get(url))
      check "URL" in refusal(api.stream(GET, url))
      check "URL" in refusal(api.sse(url))
      check (getMonoTime() - started).inMilliseconds < 1500        # nothing was retried
      sync api.close()
      check peer.finish().len == 3
