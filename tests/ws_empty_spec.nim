## Shared spec: a streamed WebSocket message with frames that carry nothing. `include`d by
## the ws_closed instantiations' modules, see ws_closed_spec.nim.

suite "empty frames in a streamed message, " & backendName:
  test "they should not end it early":
    for how in ["readChunk", "each"]:
      checkpoint how
      var th: Thread[WsSrv]
      var port: int
      startWsEmpty(th, port)
      scenario:
        let ws = await newNavi().websocket("ws://127.0.0.1:" & $port & "/")
        await ws.send("gaps")
        let r = await ws.stream()
        check r.kind == wmText
        var got: seq[string]
        if how == "each":
          r.each(chunk): got.add chunk
        else:
          for _ in 1 .. 4: got.add await r.readChunk()
          check got[2 .. 3] == ["", ""]
          got.setLen(2)
        check got == ["a", "b"]
        check r.closeCode == 0
        let blank = await ws.stream()
        check (await blank.readChunk()) == ""
        check (await ws.receive()).data == "next"
        await ws.close()
      joinThread(th)

  test "a server that sends nothing else should run into timeouts.read":
    for how in ["flood", "drip"]:
      checkpoint how
      var th: Thread[WsSrv]
      var port: int
      startWsEmpty(th, port)
      scenario:
        var cfg = initNaviConfig()
        cfg.timeouts.read = 400
        let ws = await newNavi(cfg).websocket("ws://127.0.0.1:" & $port & "/")
        await ws.send(how)
        let r = await ws.stream()
        check (await r.readChunk()) == "x"
        when backendName != "sync":
          var longest = 0                      # the event loop is there for others too
          var over = false
          proc tick() {.async.} =
            while not over:
              let before = getMonoTime()
              await sleepAsync(1.ms)
              longest = max(longest, int((getMonoTime() - before).inMilliseconds))
          let ticking = tick()
        for _ in 1 .. 2:                       # it can be asked again, for no other result
          let start = getMonoTime()
          var why = ""
          try: discard await r.readChunk()
          except response.TimeoutError as e: why = e.msg.splitLines[0]
          check why.startsWith("navi: read timed out")
          check int((getMonoTime() - start).inMilliseconds) in 350 .. 2000
        when backendName != "sync":
          over = true
          await ticking
          check longest < 200
        await ws.abort()
      joinThread(th)

suite "frames that arrive with the handshake, " & backendName:
  test "they should be received, whatever bytes they have":
    var th: Thread[WsSrv]
    var port: int
    startWsEarly(th, port)
    scenario:
      let ws = await newNavi().websocket("ws://127.0.0.1:" & $port & "/")
      for text in wsEarlyTexts: check (await ws.receive()).data == text
      await ws.close()
    joinThread(th)
