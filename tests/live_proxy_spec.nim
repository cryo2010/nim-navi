## Shared spec: `config.proxy` and `config.unixSocket` changed on a client (#587).
## Instantiated by test_live_proxy*.nim, which import a client and define `backendName` and
## `sync(x)` (await `x`, or just `x`). Not named `t*`, so the runner does not compile it
## alone.

proc fetch(api: Navi, url: string, streamed: bool): string =
  if streamed:
    let s = sync api.stream(GET, url)
    while true:
      let chunk = sync s.readChunk()
      if chunk.len == 0: break
      for b in chunk: result.add char(b)
    sync s.close()
  else: result = (sync api.get(url)).text

suite "the proxy of a live client, " & backendName:
  for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"]:
    delEnv(name)

  for streamed in [false, true]:
    test "a change should apply to the next request, on pooled connections or not" &
        (if streamed: ", streamed" else: ""):
      let origin = startHeads(answer(200, body = "direct", keep = true))
      let proxy = startHeads(answer(200, body = "proxied", keep = true))
      let url = "http://127.0.0.1:" & $origin.port & "/x"
      let through = "http://127.0.0.1:" & $proxy.port
      let api = newNavi()
      api.config.proxy = through                   # before the first request
      check api.fetch(url, streamed) == "proxied"
      api.config.proxy = ""
      check api.fetch(url, streamed) == "direct"
      api.config.proxy = through
      check api.fetch(url, streamed) == "proxied"
      putEnv("NO_PROXY", "127.0.0.1")              # read again with the next change
      api.config.proxy = through & "/"
      check api.fetch(url, streamed) == "direct"
      delEnv("NO_PROXY")
      sync api.close()
      let direct = origin.finish()
      check direct.len == 2
      for head in direct: check head.startsWith("GET /x HTTP/1.1")
      let proxied = proxy.finish()
      check proxied.len == 2
      for head in proxied: check head.startsWith("GET " & url & " HTTP/1.1")

  test "one that makes no sense should be refused, and nothing be sent":
    let origin = startHeads(answer(200))
    let api = newNavi()
    api.config.proxy = "ftp://127.0.0.1:1"
    for streamed in [false, true]:
      var why = ""
      try: discard api.fetch("http://127.0.0.1:" & $origin.port & "/", streamed)
      except UrlError as e: why = e.msg            # a ValueError that is not retried
      check "config.proxy: unsupported proxy URL scheme" in why
    expect ValueError:
      discard sync api.websocket("ws://127.0.0.1:" & $origin.port & "/")
    sync api.close()
    check origin.finish().len == 0

  when defined(posix):
    test "a Unix socket should apply, and not share connections with what was before":
      let origin = startHeads(answer(200, body = "direct", keep = true))
      let url = "http://127.0.0.1:" & $origin.port & "/x"
      let api = newNavi()
      api.config.retry.limit = 0
      check api.fetch(url, false) == "direct"
      api.config.unixSocket = "/nonexistent/s"
      expect CatchableError: discard api.fetch(url, false)     # each has its own type
      sync api.close()
      check origin.finish().len == 1
