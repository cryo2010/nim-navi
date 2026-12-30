## Shared spec: what a server may put on the wire of a WebSocket, and what navi puts there,
## over http/1.1 and h2, on every native client. Instantiated by test_ws_closed.nim,
## test_ws_closed_async.nim and test_ws_closed_chronos.nim, see ws_closed_spec.nim.

proc part(op: Opcode, data: string, fin = true): string =
  encodeFrame(op, data, masked = false, fin = fin)

proc header(op: Opcode, length: int, fin = true): string =
  ## Of a frame whose payload is not there.
  result = newString(10)
  result[0] = char((if fin: 0x80 else: 0) or op.ord)
  result[1] = '\x7f'
  for i in 0 ..< 8: result[2 + i] = char((length shr (8 * (7 - i))) and 0xff)

proc says(all: varargs[string]): seq[WsPeerPart] =
  for s in all: result.add WsPeerPart(say: s)

proc api(h2: bool, read = 10_000): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.http = if h2: {H2} else: {H1}
  cfg.timeouts.read = read
  newNavi(cfg)

template errorOf(value: untyped): string =
  ## The name of what `value` raises, "" when nothing.
  block:
    var got = ""
    try: discard value
    except CatchableError as e: got = $e.name
    got

suite "the wire of a WebSocket, " & backendName:
  test "no line break or NUL should get into the handshake, on any protocol":
    scenario:
      for http in [{H1}, {H2}, {H3}]:
        var cfg = initNaviConfig()
        cfg.http = http
        let client = newNavi(cfg)
        for bad in ["\r\nx: y", "\n", "\r", "\0"]:
          checkpoint $http & " " & bad.escape
          # Nothing listens there: it is refused before it is dialled.
          const url = "wss://127.0.0.1:1/"
          for headers in [@[("x-a", "b" & bad)], @[("x-a" & bad, "b")],
                          @[("sec-websocket-key", bad)]]:
            check errorOf(await client.websocket(url, initHeaders(headers))) == "ValueError"
          check errorOf(await client.websocket(url & "x" & bad)) == "ValueError"
  for h2 in [false, true]:
    let over = if h2: " (h2)" else: " (h1)"

    test "an answer should select nothing that was not offered" & over:
      const extensions = "Sec-WebSocket-Extensions"
      const protocol = "Sec-WebSocket-Protocol"
      for (offered, answered, ok) in [
          (@[], @[(extensions, "permessage-deflate; client_max_window_bits=15")], false),
          (@[], @[(protocol, "chat")], false),
          (@[(protocol, "chat, news")], @[(protocol, "Chat")], false),
          (@[(protocol, "chat, news")], @[(protocol, "chat"), (protocol, "news")], false),
          (@[(protocol, "chat, news")], @[(protocol, "news")], true),
          (@[(protocol, "chat")], @[(protocol, ""), (extensions, "")], true),
          (@[(extensions, "x-own; a=1")], @[(extensions, "X-Own")], true)]:
        checkpoint $(offered, answered)
        let peer = startWsPeer(WsPeerPlan(h2: h2, fields: answered))
        scenario:
          var ws: WebSocket
          let failed = errorOf(
            (ws = await api(h2).websocket(peer.url, initHeaders(offered)); true))
          check failed == (if ok: "" else: "WsHandshakeError")
          if ws != nil: await ws.close()
        check peer.ended.frames.len == ord(ok)          # its close

    test "a message should be refused as soon as a header tells that it is too large" & over:
      for say in [header(opBinary, 60 shl 20) & "abc",
                  part(opBinary, "a".repeat(600), fin = false) & header(opContinuation, 401)]:
        let peer = startWsPeer(WsPeerPlan(h2: h2, parts: says(say)))
        scenario:
          let ws = await api(h2).websocket(peer.url, maxMessageBytes = 1000)
          check errorOf(await ws.receive()) == "WsMessageTooLarge"
          check errorOf(await ws.receive()) == "WsMessageTooLarge"
        let frames = peer.ended.frames
        check frames.len == 1 and frames[0].opcode == opClose
        check frames[0].payload == closePayload(closeMessageTooBig)

  test "a streamed read should take a frame of any size, as it arrives":
    const size = maxFramePayload + 5
    var parts = @[WsPeerPart(say: header(opText, size) & "a".repeat(100), ack: true)]
    parts.add says("a".repeat(size - 100), part(opText, "next"))
    let peer = startWsPeer(WsPeerPlan(parts: parts))
    scenario:
      let ws = await api(false).websocket(peer.url, maxMessageBytes = 1000)
      let r = await ws.stream()
      check r.kind == wmText
      check (await r.readChunk()).len == 100            # the rest has yet to be sent
      await ws.send("go on")
      var total = 100
      var largest = 0
      r.each(chunk):
        total += chunk.len
        largest = max(largest, chunk.len)
      check total == size
      check largest <= 64 * 1024
      check (await ws.receive()).data == "next"
      await ws.close()
    discard peer.ended

  test "interim responses ahead of the 101 should be passed over (h1)":
    let peer = startWsPeer(WsPeerPlan(
      interim: "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: </x>\r\n\r\n",
      fields: @[("x-final", "yes")], parts: says(part(opText, "hi"))))
    scenario:
      let ws = await api(false).websocket(peer.url)
      check ws.headers.get("x-final") == "yes"
      check not ws.headers.contains("link")
      check (await ws.receive()).data == "hi"
      await ws.close()
    discard peer.ended

  test "a relative target should be resolved against prefixUrl":
    let peer = startWsPeer(WsPeerPlan())
    scenario:
      let client = api(false)
      client.config.prefixUrl = peer.url & "api"
      let ws = await client.websocket("/chat?room=1")
      await ws.close()
    check peer.ended.request.startsWith("GET /api/chat?room=1 HTTP/1.1")

  test "a message should be streamed out whatever the WebSocket and the writer are called":
    let peer = startWsPeer(WsPeerPlan())
    scenario:
      let sock = await api(false).websocket(peer.url)
      sock.stream(writer): await writer.write("a")
      sock.streamBinary(binary): await binary.write("b")
      await sock.close()
    let frames = peer.ended.frames
    check frames.mapIt(it.payload)[0 .. 3] == @["a", "", "b", ""]
    check frames.mapIt(it.opcode)[0 .. 3] ==
      @[opText, opContinuation, opBinary, opContinuation]

  test "a tunnel that the answer to the handshake ends should read as 1006 (h2)":
    let peer = startWsPeer(WsPeerPlan(h2: true, ends: peNoTunnel))
    scenario:
      let ws = await api(true, read = 5000).websocket(peer.url)
      let last = await ws.receive()
      check last.kind == wmClose
      check last.closeCode == closeAbnormal
    discard peer.ended
