## Shared spec: what a WebSocket loses, and what it says afterwards, when a read fails, is
## cancelled or has to wait, and when a write is stuck meanwhile. Instantiated by
## test_ws_end_async.nim and test_ws_end_chronos.nim, which define `backendName`,
## `within(fut, ms)` (its value, or fails) and `pendingTimers()` of the event loop.

proc errorOf(fut: Future[void]): Future[string] {.async.} =
  try: await fut
  except CatchableError as e: return e.msg.splitLines[0]

proc open(port: int, read = 0, keepAlive = 0): Future[WebSocket] =
  var cfg = initNaviConfig()
  cfg.timeouts.read = read
  newNavi(cfg).websocket("ws://127.0.0.1:" & $port & "/", keepAlive = keepAlive)

proc takeOne(ws: WebSocket) {.async.} = discard await ws.receive()
proc takeOne(r: WsReader) {.async.} = discard await r.readChunk()

proc outcome(ws: WebSocket): Future[string] {.async.} =
  try:
    let m = await ws.receive()
    return $m.kind & " " & $m.closeCode
  except CatchableError as e: return $e.name & " " & e.msg.splitLines[0]

suite "the end of a WebSocket, " & backendName:
  test "a read that fails should end it, whatever limits are set":
    let ca = testPki().path("ca")
    for tls in [false, true]:
      var wanted: seq[string]
      for (read, keepAlive) in [(0, 0), (20_000, 0), (0, 20_000), (20_000, 15_000)]:
        checkpoint "tls " & $tls & ", read " & $read & ", keepAlive " & $keepAlive
        var th: Thread[WsSrv]
        var port: int
        var gone = false
        if tls: startWsBreak(th, port, gone, testPki().path("valid"),
                             testPki().dir / "leaf.key")
        else: startWsBreak(th, port, gone)
        proc run(ca: string): Future[seq[string]] {.async.} =
          var cfg = initNaviConfig()
          cfg.timeouts.read = read
          cfg.tls.caFile = ca
          let ws = await newNavi(cfg).websocket(
            (if tls: "wss" else: "ws") & "://127.0.0.1:" & $port & "/",
            keepAlive = keepAlive)
          doAssert (await ws.receive()).data == "one"
          let next = ws.outcome()                # parked before the noise comes
          await ws.send("go")
          result.add await next.within(5000)
          var turns = 0
          while not gone and turns < 100:        # before another receive
            await pause(20)
            inc turns
          result.add $gone
          for _ in 1 .. 2: result.add await ws.outcome().within(5000)
        let got = waitFor run(ca)
        joinThread(th)
        check got[1] == "true"                   # the connection was dropped at once
        check got[0].len > 0 and got[0] == got[2] and got[2] == got[3]
        if wanted.len == 0: wanted = got
        check got == wanted

  test "a close should wake every receive at once, whatever limits are set":
    for (read, keepAlive) in [(0, 0), (20_000, 0), (0, 20_000)]:
      checkpoint "read " & $read & ", keepAlive " & $keepAlive
      var th: Thread[WsSrv]
      var port: int
      startWsEcho(th, port)
      proc run(): Future[seq[string]] {.async.} =
        let ws = await open(port, read, keepAlive)
        let first = ws.outcome()
        let second = ws.outcome()
        await pause(50)
        await ws.close()
        for parked in [first, second]: result.add await parked.within(500)
      for how in waitFor run(): check "closed WebSocket" in how
      joinThread(th)

  test "it should not end with the client":
    var th: Thread[WsSrv]
    var port: int
    startWsEcho(th, port)
    proc run(): Future[bool] {.async.} =
      let api = newNavi(initNaviConfig())
      let ws = await api.websocket("ws://127.0.0.1:" & $port & "/")
      let parked = ws.receive()
      await api.close()
      await pause(50)
      doAssert not parked.finished
      await ws.send("still here")
      result = (await parked.within(5000)).data == "still here"
      await ws.close()
    check waitFor run()
    joinThread(th)

  test "a long limit should not leave a timer behind for every message":
    var th: Thread[WsSrv]
    var port: int
    startWsEcho(th, port)
    proc run(): Future[int] {.async.} =
      var cfg = initNaviConfig()
      cfg.timeouts.read = 600_000
      cfg.timeouts.total = 600_000
      let ws = await newNavi(cfg).websocket("ws://127.0.0.1:" & $port & "/",
                                            keepAlive = 500_000)
      # chronos clears out what was cancelled, but only up to the first timer that was not.
      let waiting = pause(300_000)
      let before = pendingTimers()
      for i in 1 .. 200:
        await ws.send($i)
        doAssert (await ws.receive()).data == $i
      await pause(1500)
      result = pendingTimers() - before
      doAssert not waiting.finished
      await ws.close()
    check (waitFor run()) < 10
    joinThread(th)

  test "an error should be raised by every later receive":
    var th: Thread[WsSrv]
    var port: int
    var sawEof = false
    startWsMisbehave(th, port, sawEof)
    proc run(): Future[seq[string]] {.async.} =
      let ws = await open(port)
      await ws.send("masked")
      for _ in 0 ..< 3: result.add await errorOf(ws.takeOne())
      await ws.close()
      result.add await errorOf(ws.takeOne())
    let got = waitFor run()
    joinThread(th)
    check got[0].len > 0
    check got == @[got[0], got[0], got[0], got[0]]

  test "an error that is raised again and again should not grow":
    var th: Thread[WsSrv]
    var port: int
    var sawEof = false
    startWsMisbehave(th, port, sawEof)
    proc run(): Future[seq[int]] {.async.} =
      let ws = await open(port)
      await ws.send("splitbad")
      let r = await ws.stream()
      doAssert (await r.readChunk()).len > 0
      for i in 1 .. 400:
        try:
          if i mod 2 == 0: await r.takeOne()
          else: await ws.takeOne()
        except CatchableError as e:
          if i in [20, 399, 400]: result.add e.getStackTraceEntries.len + e.msg.len
    let got = waitFor run()
    joinThread(th)
    check got.len == 3
    check max(got) < 2 * got[0] + 500

  test "an error in the middle of a streamed message should be raised by every later read":
    for cmd in ["datamid", "splitbad"]:
      checkpoint cmd
      var th: Thread[WsSrv]
      var port: int
      var sawEof = false
      startWsMisbehave(th, port, sawEof)
      proc run(): Future[seq[string]] {.async.} =
        let ws = await open(port)
        await ws.send(cmd)
        let r = await ws.stream()
        doAssert (await r.readChunk()).len > 0
        for _ in 0 ..< 3: result.add await errorOf(r.takeOne())
        result.add await errorOf(ws.takeOne())
      let got = waitFor run()
      joinThread(th)
      check got[0].len > 0
      check got == @[got[0], got[0], got[0], got[0]]

  test "after a close there is nothing more to receive":
    var th: Thread[WsSrv]
    var port: int
    startWsEcho(th, port)
    proc run(): Future[(WsMessageKind, string)] {.async.} =
      let ws = await open(port)
      await ws.send("bye")
      result[0] = (await ws.receive()).kind
      result[1] = await errorOf(ws.takeOne())
    let got = waitFor run()
    joinThread(th)
    check got == (wmClose, "navi: receive on a closed WebSocket")

  test "the read timeout should lose nothing":
    var th: Thread[WsSrv]
    var port: int
    startWsLate(th, port)
    proc run(): Future[(int, string)] {.async.} =
      let ws = await open(port, read = wsLateMs div 3)
      while true:
        try:
          result[1] = (await ws.receive()).data
          break
        except response.TimeoutError: inc result[0]
      await ws.abort()
    let (timeouts, data) = waitFor run()
    joinThread(th)
    check timeouts in 1 .. 3
    check data == "late"

  test "what arrives should be received while a send is stuck":
    var th: Thread[WsSrv]
    var port: int
    startWsDeaf(th, port)
    proc run(): Future[seq[string]] {.async.} =
      let ws = await open(port)
      let sending = ws.send(newString(24 shl 20), binary = true)
      for _ in 0 ..< 3: result.add (await ws.receive().within(4000)).data
      doAssert not sending.finished
      await ws.abort()
      discard await errorOf(sending)
    let got = waitFor run()
    joinThread(th)
    check got == @["0", "1", "2"]

  test "a peer that takes nothing for timeouts.read should be a timeout, not an end":
    # The write of an answer to a ping notices and hangs up. Often the read sees that before
    # the write has told why, so there are several.
    for h2 in [false, true]:
      checkpoint "h2 " & $h2
      var peers: seq[WsPeer]
      for _ in 1 .. 6: peers.add startWsPeer(WsPeerPlan(tls: true, h2: h2, ends: peFlood))
      proc one(url: string, h2: bool): Future[string] {.async.} =
        var cfg = initNaviConfig()
        cfg.timeouts.read = 500
        cfg.tls.insecureSkipVerify = true
        cfg.http = if h2: {H2} else: {H1}
        return await (await newNavi(cfg).websocket(url)).outcome()
      proc run(urls: seq[string], h2: bool): Future[seq[string]] {.async.} =
        var all: seq[Future[string]]
        for url in urls: all.add one(url, h2)
        for each in all: result.add await each.within(60_000)
      var urls: seq[string]
      for peer in peers: urls.add peer.url
      let got = waitFor run(urls, h2)
      for peer in peers: discard peer.ended
      check got.countIt(it.startsWith("TimeoutError navi: ")) == got.len

  test "a peer that answers no http/2 PING should be a timeout, not an end":
    let peer = startWsPeer(WsPeerPlan(h2: true))
    proc run(url: string): Future[string] {.async.} =
      var cfg = initNaviConfig()
      cfg.timeouts.h2KeepAlive = 200
      cfg.tls.insecureSkipVerify = true
      cfg.http = {H2}
      return await (await newNavi(cfg).websocket(url)).outcome().within(20_000)
    check waitFor(run(peer.url)).startsWith("TimeoutError navi: http/2 keepalive")
    discard peer.ended

  test "the keepalive should leave a long send alone while the peer takes it":
    var th: Thread[WsSrv]
    var port: int
    startWsSlow(th, port)
    proc run(): Future[string] {.async.} =
      let ws = await open(port, keepAlive = 1200)     # (it takes over 5 s)
      let sending = ws.send(newString(8_000_000))
      result = (await ws.receive().within(30_000)).data
      await sending
      await ws.close()
    check (waitFor run()) == "8000000"
    joinThread(th)
