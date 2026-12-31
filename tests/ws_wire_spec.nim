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

template errorMsg(value: untyped): string =
  block:
    var got = ""
    try: discard value
    except CatchableError as e: got = e.msg
    got

template sentBy(peer: WsPeer): string =
  ## What the client sent, "." for the end of a message: `one|two.` has two fragments.
  var all = ""
  for f in peer.ended.frames:
    all.add (case f.opcode
             of opText, opBinary: f.payload
             of opContinuation: "|" & f.payload
             else: "<" & $f.opcode & ">")
    if f.opcode in {opText, opBinary, opContinuation} and f.fin: all.add "."
  all

proc cutWrites(ws: WebSocket) =
  ## Have every further write on the connection of `ws` fail, as once the peer has closed it.
  ## What the peer has sent can still be read.
  privateAccess(WebSocket)
  privateAccess(typeof(ws[]))
  let link = when backendName == "sync": ws else: ws.link
  privateAccess(typeof(link))
  privateAccess(typeof(link.tr))
  privateAccess(be.Conn)
  template fdOf(c: be.Conn): SocketHandle =
    when backendName == "chronos": SocketHandle(c.transport.fd) else: SocketHandle(c.fd)
  let fd =
    if $link.tr.kind == "wkH1": fdOf(link.tr.conn)
    else:
      when backendName == "sync":
        privateAccess(typeof(link.tr.h2c))
        privateAccess(typeof(link.tr.h2c[]))
        fdOf(link.tr.h2c.sock)
      else:
        privateAccess(typeof(link.tr.mux))
        fdOf(link.tr.mux.transport)
  check shutdown(fd, 1) == 0                      # SHUT_WR, SD_SEND

suite "the wire of a WebSocket, " & backendName:
  test "what has arrived should survive writes that fail":
    # The peer sends its messages and closes, while the client is still sending.
    const all = 12
    for (h2, tls) in [(false, false), (false, true), (true, true)]:
      checkpoint "h2 " & $h2 & ", tls " & $tls
      var parts = @[WsPeerPart(say: part(opText, "hi"), ack: true)]
      for i in 0 ..< all: parts.add says(part(opText, $i & "a".repeat(2000)))
      let peer = startWsPeer(WsPeerPlan(h2: h2, tls: tls, parts: parts,
                                        ends: peHangUp))
      scenario:
        let ws = await api(h2).websocket(peer.url)
        check (await ws.receive()).data == "hi"
        await ws.send("go on")
        ws.cutWrites()
        # Of different lengths: OpenSSL takes the second for a bad retry of the first.
        for n in [900, 5]: discard errorOf((await ws.send("a".repeat(n)); true))
        for i in 0 ..< all:
          let m = await ws.receive()
          check m.kind == wmText and m.data == $i & "a".repeat(2000)
        check (await ws.receive()).closeCode == closeAbnormal
        check errorOf((await ws.send("b"); true)) == "IOError"
        await ws.close()
      discard peer.ended

  when defined(posix):
    test "a refusal that has arrived should survive a write that fails (h2)":
      let peer = startWsPeer(WsPeerPlan(h2: true, cut: true, status: "403 Forbidden"))
      scenario:
        check errorOf(await api(true).websocket(peer.url)) == "WsHandshakeError"
      discard peer.ended

  when backendName != "sync":
    test "a reader and a receive that wait at the same time should not mix their messages":
      let peer = startWsPeer(WsPeerPlan(parts: @[
        WsPeerPart(say: part(opText, "one", fin = false), ack: true),
        WsPeerPart(say: part(opContinuation, "rest") & part(opText, "two") &
                        part(opText, "three"))]))
      scenario:
        let ws = await api(false).websocket(peer.url)
        let r = await ws.stream()
        check (await r.readChunk()) == "one"
        let next = ws.receive()                    # is woken first, so it skips "rest"
        let chunk = r.readChunk()
        await ws.send("go on")
        check (await next).data == "two"
        check "skipped" in errorMsg(await chunk)
        check (await ws.receive()).data == "three"
        await ws.close()
      discard peer.ended

  for h2 in [false, true]:
    let over = if h2: " (h2)" else: " (h1)"

    test "the handshake should carry what the config and the jar have for its URL" & over:
      proc lines(request: string): seq[string] =
        for line in request.splitLines:
          let at = line.find(": ")
          if at > 0: result.add line[0 ..< at].toLowerAscii & line[at .. ^1]
      let peers = [
        startWsPeer(WsPeerPlan(h2: h2, tls: true,
          fields: @[("Set-Cookie", "sid=1; Path=/; Secure")])),
        startWsPeer(WsPeerPlan(h2: h2, tls: true)),
        startWsPeer(WsPeerPlan(h2: h2, tls: true))]
      scenario:
        let client = api(h2)
        client.config.headers = initHeaders({"X-Api": "config", "X-Both": "config"})
        client.config.auth = basicAuth("me", "pw")
        for i, peer in peers:
          let own = if i < 2: @[("x-both", "own")]
                    else: @[("Authorization", "Bearer own"), ("Cookie", "c=own")]
          let ws = await client.websocket(peer.url, initHeaders(own))
          await ws.close()
      let first = peers[0].ended.request.lines
      let second = peers[1].ended.request.lines
      let third = peers[2].ended.request.lines
      check "x-api: config" in first
      check "x-both: own" in first and "x-both: config" notin first
      check "authorization: Basic bWU6cHc=" in first
      check first.countIt(it.startsWith("cookie")) == 0
      check "cookie: sid=1" in second            # what the first answer has set
      check "authorization: Bearer own" in third
      check third.countIt(it.startsWith("authorization")) == 1
      check "cookie: c=own" in third
      check third.countIt(it.startsWith("cookie")) == 1

    when backendName != "sync":
      test "what the config says when the open begins should count for the WebSocket" & over:
        let peer = startWsPeer(WsPeerPlan(h2: h2, tls: true))
        scenario:
          privateAccess(WebSocket)
          let client = api(h2)
          client.config.auth = bearerAuth("then")
          client.config.timeouts.read = 7000
          client.config.timeouts.total = 8000
          let opening = client.websocket(peer.url)
          client.config.auth = bearerAuth("now")
          client.config.timeouts.read = 1
          client.config.timeouts.total = 1
          let ws = await opening
          privateAccess(typeof(ws.link))
          check ws.readMs == 7000 and ws.link.sendMs == 8000
          await ws.close()
        check "Bearer then" in peer.ended.request

    when backendName != "chronos" and not compileOption("panics"):
      # (chronos lets a Defect end the program)
      test "a Defect in the sink of a drain should close the WebSocket" & over:
        let peer = startWsPeer(WsPeerPlan(h2: h2, parts: says(
          part(opText, "one", fin = false), part(opContinuation, "1"), part(opText, "two"))))
        scenario:
          let ws = await api(h2).websocket(peer.url)
          let r = await ws.stream()
          when backendName == "sync":
            let bug = proc(data: string) = raise newException(FieldDefect, "a bug")
          else:
            let bug = proc(data: string): Future[void] {.async.} =
              raise newException(FieldDefect, "a bug")
          var seen = ""
          try: await r.drain(bug)
          except FieldDefect as e: seen = e.msg
          check seen.startsWith("a bug")           # (asyncdispatch adds a trace)
          check getCurrentException() == nil
          check errorOf(await ws.receive()) == "IOError"
          discard peer.ended                       # which waits for the end of the connection

    test "a message whose reader was left early should be skipped" & over:
      let peer = startWsPeer(WsPeerPlan(h2: h2, parts: says(
        part(opText, "one", fin = false), part(opContinuation, "\xe2\x82", fin = false),
        part(opPing, "p"), part(opContinuation, "c".repeat(3000), fin = false),
        part(opContinuation, "\xac"),
        part(opText, "two"),
        part(opBinary, "three", fin = false),
        header(opContinuation, 20_000) & "b".repeat(10_000), "b".repeat(10_000),
        part(opText, "four", fin = false), part(opContinuation, "4"),
        part(opBinary, "five"))))
      scenario:
        let ws = await api(h2).websocket(peer.url, maxMessageBytes = 1000)
        let first = await ws.stream()
        check (await first.readChunk()) == "one"
        check (await ws.receive()).data == "two"
        let third = await ws.stream()              # and not even begun to read
        let fourth = await ws.stream()
        var got = ""
        fourth.each(chunk): got.add chunk
        check got == "four4"
        check (await fourth.readChunk()) == ""
        template goOn() = first.each(chunk): discard
        check "skipped" in errorMsg((goOn(); true))    # which leaves the WebSocket alone
        check (await ws.receive()).data == "five"
        check "skipped" in errorMsg(await first.readChunk())
        check "skipped" in errorMsg(await third.readChunk())
        await ws.close()
      check peer.ended.frames.mapIt(it.payload) == @["p", closePayload(closeNormal)]

  test "the answer that refuses a handshake should set its cookies as well":
    let peers = [startWsPeer(WsPeerPlan(status: "401 Unauthorized",
                                        fields: @[("Set-Cookie", "login=1; Path=/")])),
                 startWsPeer(WsPeerPlan())]
    scenario:
      let client = api(false)
      check errorOf(await client.websocket(peers[0].url)) == "WsHandshakeError"
      let ws = await client.websocket(peers[1].url)
      await ws.close()
    discard peers[0].ended
    check "\r\ncookie: login=1\r\n" in peers[1].ended.request.toLowerAscii

  test "a cookie for TLS only should not go out without it":
    let peers = [startWsPeer(WsPeerPlan(tls: true,
                   fields: @[("Set-Cookie", "a=1; Secure"), ("Set-Cookie", "b=2")])),
                 startWsPeer(WsPeerPlan())]
    scenario:
      let client = api(false)
      for peer in peers:
        let ws = await client.websocket(peer.url)
        await ws.close()
    discard peers[0].ended
    check "\r\ncookie: b=2\r\n" in peers[1].ended.request.toLowerAscii

  test "a new message in place of the rest of a skipped one should be answered with 1002":
    let peer = startWsPeer(WsPeerPlan(
      parts: says(part(opText, "half", fin = false) & part(opText, "new"))))
    scenario:
      let ws = await api(false).websocket(peer.url)
      check (await (await ws.stream()).readChunk()) == "half"
      check errorOf(await ws.receive()) == "ValueError"
    check peer.ended.frames[^1].payload == closePayload(closeProtocolError)

  test "a message that a receive has given up should be read on by a stream":
    let peer = startWsPeer(WsPeerPlan(parts: @[
      WsPeerPart(say: part(opText, "one", fin = false), ack: true),
      WsPeerPart(say: part(opContinuation, "two") & part(opText, "three"))]))
    scenario:
      let ws = await api(false, read = 300).websocket(peer.url)
      check errorOf(await ws.receive()) == "TimeoutError"
      await ws.send("go on")
      let r = await ws.stream()
      check r.kind == wmText
      var got: seq[string]
      r.each(chunk): got.add chunk
      check got == @["one", "two"]
      check (await ws.receive()).data == "three"
      await ws.close()
    discard peer.ended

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
          check errorOf(await client.websocket(url & "x" & bad)) == "UrlError"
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
          await ws.abort()                       # (in case it is still open)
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

  test "no message should start inside one that is streamed out":
    const refusal = "navi: a stream(writer) block is open on this WebSocket"
    let peer = startWsPeer(WsPeerPlan())
    scenario:
      let ws = await api(false).websocket(peer.url)
      template refused(call: untyped) =
        try:
          call
          check false
        except WsBusyError as e: check e.msg.splitLines[0] == refusal
      var late: WsWriter
      ws.stream(writer):
        refused(await ws.send("x"))                        # before anything is written, too
        await writer.write("one")
        refused(await ws.send("x"))
        refused(await ws.send("x", binary = true))
        refused:
          ws.stream(other): await other.write("x")
        refused:
          ws.streamBinary(other): await other.write("x")
        await ws.ping("?")
        await writer.write("two")
        late = writer
      check errorOf((await late.write("x"); true)) == "IOError"
      await ws.send("three")
      await ws.close()
    check peer.sentBy == "one<opPing>|two|.three.<opClose>"

  test "a streamed message should be finished however its block is left":
    let peer = startWsPeer(WsPeerPlan())
    scenario:
      let ws = await api(false).websocket(peer.url)
      proc leaves(): Future[string] {.async.} =
        ws.stream(writer):
          await writer.write("one")
          if ws.headers.len > 0: return "early"
        return "late"
      check (await leaves()) == "early"
      for i in 1 .. 2:
        ws.stream(writer):
          await writer.write($i)
          if i == 1: break
          await writer.write("more")
      await ws.close()
    check peer.sentBy == "one|.1|.2|more|.<opClose>"

  for h2 in [false, true]:
    test "a block that is left early should never raise, h2: " & $h2:
      # asyncdispatch would raise it in the event loop, out of reach of the caller.
      type How = enum byReturn, byBreak, byEnd
      for how in How:
        for (text, ok) in [("one", true), ("\xe2\x82", false)]:
          checkpoint $(how, ok)
          let peer = startWsPeer(WsPeerPlan(h2: h2))
          scenario:
            let ws = await api(h2).websocket(peer.url)
            proc leaves(): Future[string] {.async.} =
              ws.stream(writer):
                await writer.write(text)
                if how == byReturn: return "returned"
                if how == byBreak: break
              return "went on"
            var got = ""
            let failed = errorOf((got = await leaves(); true))
            check failed == (if ok or how != byEnd: "" else: "ValueError")
            if failed == "": check got == (if how == byReturn: "returned" else: "went on")
            # At once, while the end of the message may still be on its way.
            check errorOf((await ws.send("two"); true)) == (if ok: "" else: "IOError")
            if ok:
              ws.stream(writer): await writer.write("three")
            when backendName != "sync": await sleepAsync(20.ms)
            if not ok:
              check errorOf(await ws.receive()) == (if how == byEnd: "IOError" else: "ValueError")
            await ws.close()
          check peer.sentBy == (if ok: "one|.two.three|.<opClose>" else: "\xe2\x82")

    test "a block that is left after the server has closed should not raise, h2: " & $h2:
      let peer = startWsPeer(WsPeerPlan(h2: h2,
        parts: says(part(opClose, closePayload(closeGoingAway)))))
      scenario:
        let ws = await api(h2).websocket(peer.url)
        proc leaves(): Future[bool] {.async.} =
          ws.stream(writer):
            await writer.write("one")
            if (await ws.receive()).kind == wmClose: return true
        check await leaves()
        when backendName != "sync": await sleepAsync(20.ms)
        check errorOf((await ws.send("two"); true)) == "IOError"
        await ws.close()
      discard peer.ended

  test "a streamed message should not be finished when its block raises":
    for defect in [false, true]:
      let peer = startWsPeer(WsPeerPlan())
      scenario:
        let ws = await api(false).websocket(peer.url)
        var got = ""
        try:
          ws.stream(writer):
            await writer.write("one")
            if defect: raise newException(IndexDefect, "own")
            raise newException(KeyError, "own")
        except KeyError, IndexDefect: got = getCurrentExceptionMsg()
        check "own" in got
        check errorOf((await ws.send("x"); true)) == "IOError"
        await ws.close()
      check peer.sentBy == "one"

  when backendName != "sync":
    test "writes that are not waited for should make one message":
      let peer = startWsPeer(WsPeerPlan())
      scenario:
        let ws = await api(false).websocket(peer.url)
        ws.stream(writer):
          let a = writer.write("a".repeat(8 shl 20))       # it cannot leave at once
          let b = writer.write("b")
          await a
          await b
        await ws.close()
      check peer.ended.frames.mapIt((it.opcode, it.payload.len, it.fin)) ==
        @[(opText, 8 shl 20, false), (opContinuation, 1, false),
          (opContinuation, 0, true), (opClose, 2, true)]

    test "a send from another task should be refused while a block is open":
      let peer = startWsPeer(WsPeerPlan())
      scenario:
        let ws = await api(false).websocket(peer.url)
        proc other(): Future[string] {.async.} =
          await sleepAsync(20.ms)
          try: await ws.send("x")
          except IOError as e: return e.msg.splitLines[0]
        let pending = other()
        ws.stream(writer):
          await writer.write("one")
          check (await pending) == "navi: a stream(writer) block is open on this WebSocket"
        await ws.close()
      check peer.sentBy == "one|.<opClose>"

  for (name, h2, ends) in [("h1", false, peHangUp), ("h2", true, peHangUp),
                           ("h2, reset", true, peReset), ("h2, GOAWAY", true, peGoAway)]:
    test "a connection that is lost should read as 1006: " & name:
      let peer = startWsPeer(WsPeerPlan(h2: h2, ends: ends, parts: says(part(opText, "hi"))))
      scenario:
        let ws = await api(h2).websocket(peer.url)
        check (await ws.receive()).data == "hi"
        if ends == peReset:
          await ws.send("go")                  # it has got there, so this is no failure
          check (await ws.receive()).data == "late"
        let last = await ws.receive()
        check last.kind == wmClose
        check last.closeCode == closeAbnormal
        check errorOf(await ws.receive()) == "IOError"
        await ws.close()
      discard peer.ended

  test "what came before a mistake of the server should be received (h2)":
    # navi resets the stream for each of these, before the program has read anything.
    for (name, mistake) in {
        "WINDOW_UPDATE of 0": encodeWindowUpdate(1, 0),
        "window overflow": encodeWindowUpdate(1, high(int32).uint32),
        "a second HEADERS that does not end the stream":
          encodeHeaders(1, "\x88", endStream = false, endHeaders = true)}:
      checkpoint name
      let peer = startWsPeer(WsPeerPlan(h2: true, raw: mistake, parts: says(
        part(opText, "one"), part(opText, "two"),
        part(opClose, closePayload(closeNormal)))))
      scenario:
        let ws = await api(true).websocket(peer.url)
        when backendName != "sync": await sleepAsync(200.ms)
        check (await ws.receive()).data == "one"
        check (await ws.receive()).data == "two"
        check (await ws.receive()).closeCode == closeNormal
        await ws.close()
      discard peer.ended

  test "a send that the end of the stream cuts off should raise, and receive go on (h2)":
    let peer = startWsPeer(WsPeerPlan(h2: true, ends: peReset))
    scenario:
      let ws = await api(true).websocket(peer.url)
      check errorOf((await ws.send("a".repeat(1 shl 20)); true)) == "IOError"
      check errorOf((await ws.send("b"); true)) == "IOError"
      check (await ws.receive()).data == "late"
      check (await ws.receive()).closeCode == closeAbnormal
      await ws.close()
    discard peer.ended

  for h2 in [false, true]:
    test "a server that says nothing for timeouts.read should be a timeout, h2: " & $h2:
      for ends in [peSilent, peNoSettings, peStay]:
        if ends == peNoSettings and not h2: continue
        let peer = startWsPeer(WsPeerPlan(h2: h2, ends: ends))
        scenario:
          let api = api(h2, read = 1000)     # which bounds the open, too
          if ends != peStay:
            check errorOf(await api.websocket(peer.url)) == "TimeoutError"
          else:
            let ws = await api.websocket(peer.url)
            check errorOf(await ws.receive()) == "TimeoutError"
            check errorOf(await ws.receive()) == "TimeoutError"
            await ws.close()
        discard peer.ended

  test "a TLS connection that breaks should not pass for one that ended (h2)":
    let peer = startWsPeer(WsPeerPlan(h2: true, ends: peGarbage,
                                      parts: says(part(opText, "hi"))))
    scenario:
      let ws = await api(true).websocket(peer.url)
      check (await ws.receive()).data == "hi"
      check errorOf(await ws.receive()) == "IOError"
      await ws.close()
    discard peer.ended

  when backendName == "chronos":
    test "the end of a cut-off message should be known when its goodbye is cancelled (h2)":
      let peer = startWsPeer(WsPeerPlan(h2: true, parts: says(
        part(opText, "half", fin = false) & part(opClose, closePayload(closeGoingAway)))))
      scenario:
        let ws = await api(true).websocket(peer.url)
        let r = await ws.stream()
        check (await r.readChunk()) == "half"
        let stuck = ws.send("a".repeat(1 shl 20))     # more than the peer has room for
        let last = r.readChunk()
        await sleepAsync(50.ms)
        check not last.finished
        last.cancelSoon()
        check errorOf(await last) == "CancelledError"
        check r.closeCode == closeGoingAway
        check "in the middle of a message" in errorMsg(await r.readChunk())
        check errorOf((await stuck; true)) != ""
        await ws.close()
      discard peer.ended

    test "a receive that is cancelled during its goodbye should end so (h2, #642)":
      # It gave the close message, and a loop around it went on in spite of the cancellation.
      for say in [part(opClose, closePayload(closeGoingAway)), part(opContinuation, "?")]:
        let peer = startWsPeer(WsPeerPlan(h2: true, parts: says(say)))
        scenario:
          let ws = await api(true).websocket(peer.url)
          let stuck = ws.send("a".repeat(1 shl 20))     # more than the peer has room for
          let last = ws.receive()
          await sleepAsync(50.ms)
          check not last.finished
          await last.cancelAndWait()
          check last.cancelled
          check errorOf((await stuck; true)) != ""
          await ws.close()
        discard peer.ended

  for h2 in [false, true]:
    test "a message that is cut off should raise, h2: " & $h2:
      for (say, code) in [(part(opClose, closePayload(closeGoingAway)), closeGoingAway),
                          (part(opClose, ""), closeNoStatus),
                          ("", closeAbnormal),
                          (part(opContinuation, ".")[0 ..< 2], closeAbnormal)]:
        for whole in [false, true]:
          checkpoint $(code, whole)
          let peer = startWsPeer(WsPeerPlan(h2: h2, ends: peHangUp,
            parts: says(part(opBinary, "half", fin = false) & say)))
          scenario:
            let ws = await api(h2).websocket(peer.url)
            let r = await ws.stream()
            var got = ""
            var why = ""
            try:
              if whole:
                r.each(chunk): got.add chunk
              else:
                while true:
                  let chunk = await r.readChunk()
                  if chunk.len == 0: break
                  got.add chunk
            except IOError as e: why = e.msg
            check got == "half"
            check "in the middle of a message (code " & $code & ")" in why
            check r.closeCode == code
            check errorOf(await r.readChunk()) == "IOError"      # and it stays that way
          discard peer.ended

  test "a new message in the middle of another should read as 1002":
    let peer = startWsPeer(WsPeerPlan(
      parts: says(part(opText, "half", fin = false) & part(opText, "new"))))
    scenario:
      let ws = await api(false).websocket(peer.url)
      let r = await ws.stream()
      check (await r.readChunk()) == "half"
      for _ in 1 .. 2:
        check errorOf(await r.readChunk()) == "IOError"
        check r.closeCode == closeProtocolError
      await ws.close()
    check peer.ended.frames[^1].payload == closePayload(closeProtocolError)

  test "nothing should be sent that the peer has to refuse":
    let peer = startWsPeer(WsPeerPlan())
    const long = "\u20ac".repeat(41)                       # 123 bytes
    scenario:
      let ws = await api(false).websocket(peer.url)
      template refused(call: untyped) = check errorOf((call; true)) == "ValueError"
      for code in [0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535]:
        refused(await ws.close(uint16(code)))
      refused(await ws.close(closeNormal, long & "."))
      refused(await ws.close(closeNormal, "\xff"))
      refused(await ws.send("caf\xe9"))
      refused(await ws.ping("a".repeat(126)))
      ws.stream(writer):
        refused(await writer.write("\xff"))
        await writer.write("\xe2\x82")                    # a code point in two halves
        refused(await writer.write("a"))
        await writer.write("\xac")
      await ws.ping("a".repeat(125))
      await ws.send("caf\xe9", binary = true)
      await ws.close(4999, long)
      await ws.close(0)                                    # nothing to send any more
    let frames = peer.ended.frames
    check frames.mapIt(it.payload) ==
      @["\xe2\x82", "\xac", "", "a".repeat(125), "caf\xe9", closePayload(4999, long)]

  test "text that ends in the middle of a code point should not be finished":
    let peer = startWsPeer(WsPeerPlan())
    scenario:
      let ws = await api(false).websocket(peer.url)
      template half() =
        ws.stream(writer): await writer.write("\xe2\x82")
      check errorOf((half(); true)) == "ValueError"
      await ws.close()
    check peer.ended.frames.mapIt(it.fin) == @[false]

  test "text that is not UTF-8 should be answered with 1007":
    for streamed in [false, true]:
      for say in [part(opText, "caf\xe9"), part(opClose, closePayload(closeNormal, "\xff"))]:
        checkpoint $(streamed, say.escape)
        let peer = startWsPeer(WsPeerPlan(parts: says(say)))
        scenario:
          let ws = await api(false).websocket(peer.url)
          var r: WsReader
          template take() =
            if not streamed: discard await ws.receive()
            else:
              if r == nil: r = await ws.stream()
              discard await r.readChunk()
          try:
            take()
            check false
          except ValueError as e:
            check "invalid UTF-8" in e.msg
            # Again while the first is still being handled: an equal one is raised then.
            check errorOf((take(); true)) == "WsInvalidUtf8"
          check errorOf((take(); true)) == "WsInvalidUtf8"
          if r != nil: check r.closeCode == closeInvalidPayload
        check peer.ended.frames[^1].payload == closePayload(closeInvalidPayload)

  test "a tunnel that the answer to the handshake ends should read as 1006 (h2)":
    let peer = startWsPeer(WsPeerPlan(h2: true, ends: peNoTunnel))
    scenario:
      let ws = await api(true, read = 5000).websocket(peer.url)
      let last = await ws.receive()
      check last.kind == wmClose
      check last.closeCode == closeAbnormal
    discard peer.ended
