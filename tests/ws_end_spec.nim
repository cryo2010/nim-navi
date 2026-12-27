## Shared spec: what a WebSocket loses, and what it says afterwards, when a read fails, is
## cancelled or has to wait, and when a write is stuck meanwhile. Instantiated by
## test_ws_end_async.nim and test_ws_end_chronos.nim, which define `backendName`
## and `within(fut, ms)` (its value, or fails).

proc errorOf(fut: Future[void]): Future[string] {.async.} =
  try: await fut
  except CatchableError as e: return e.msg.splitLines[0]

proc open(port: int, read = 0, keepAlive = 0): Future[WebSocket] =
  var cfg = initNaviConfig()
  cfg.timeouts.read = read
  newNavi(cfg).websocket("ws://127.0.0.1:" & $port & "/", keepAlive = keepAlive)

proc takeOne(ws: WebSocket) {.async.} = discard await ws.receive()
proc takeOne(r: WsReader) {.async.} = discard await r.readChunk()

suite "the end of a WebSocket, " & backendName:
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

  test "the keepalive should leave a long send alone while the peer takes it":
    var th: Thread[WsSrv]
    var port: int
    startWsSlow(th, port)
    proc run(): Future[string] {.async.} =
      let ws = await open(port, keepAlive = 700)
      let sending = ws.send(newString(4_000_000))
      result = (await ws.receive().within(30_000)).data
      await sending
      await ws.close()
    check (waitFor run()) == "4000000"
    joinThread(th)
