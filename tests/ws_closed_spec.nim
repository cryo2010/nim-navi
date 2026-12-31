## Shared spec: what is left of a WebSocket after the caller's own `close` or `abort`, on
## every native client. Instantiated by test_ws_closed.nim, test_ws_closed_async.nim and
## test_ws_closed_chronos.nim, which import their client and define `backendName`, the shim
## `scenario` and, on the async ones, `within(fut, ms)`.

const closedErr = "navi: receive on a closed WebSocket"

template failureOf(body: untyped): string =
  ## The first line of the message of what `body` raises, "" when nothing.
  block:
    var got = ""
    try: body
    except IOError as e: got = e.msg.splitLines[0]
    except CatchableError as e: got = $e.name & ": " & e.msg
    got

template failureOfGet(value: untyped): string =
  failureOf: discard value

proc config(ca: string, read = 0): NaviConfig =
  result = initNaviConfig()
  result.tls.caFile = ca
  result.timeouts.read = read

when defined(posix):
  import std/atomics
  from std/posix import nil

  var sigPipes: Atomic[int]                    # those that the client's thread got
  var watched {.threadvar.}: bool

  proc onSigPipe(sig: cint) {.noconv.} =
    if watched: sigPipes.atomicInc

  suite "SIGPIPE, " & backendName:
    for tls in [false, true]:
      test "writing to a peer that has gone should not raise it, tls: " & $tls & " (#674)":
        # A program that does not ignore the signal would end. Nim's runtime ignores it,
        # but for `-d:noSignalHandler`, and a program may undo that.
        let (cert, key) = if tls: (testPki().path("valid"), testPki().dir / "leaf.key")
                          else: ("", "")
        var th: Thread[WsSrv]
        var port: int
        startWsLastWords(th, port, cert, key)
        scenario:
          var cfg = config(testPki().path("ca"))
          let ws = await newNavi(cfg).websocket(
            (if tls: "wss" else: "ws") & "://127.0.0.1:" & $port & "/")
          joinThread(th)                       # it has hung up
          let before = posix.signal(posix.SIGPIPE, onSigPipe)
          watched = true
          sigPipes.store(0)
          var why = ""
          # The answer to the first write is a reset, and the next one fails.
          for i in 1 .. 200:
            why = failureOf(await ws.send("x"))
            if why.len > 0: break
            os.sleep(1)
          check why.len > 0
          await ws.abort()
          posix.signal(posix.SIGPIPE, before)
          watched = false
          check sigPipes.load == 0

suite "a WebSocket that the caller has closed, " & backendName:
  for tls in [false, true]:
    let ca = testPki().path("ca")
    let (cert, key) = if tls: (testPki().path("valid"), testPki().dir / "leaf.key")
                      else: ("", "")
    let scheme = if tls: "wss" else: "ws"

    for how in ["close", "abort", "mid-message"]:
      test how & " should end receiving and writing, tls: " & $tls:
        # Everything has arrived by the time of the close, pings included: none of it may
        # be delivered or answered any more.
        var th: Thread[WsSrv]
        var port: int
        var sent: SharedText
        startWsBurst(th, port, sent, cert, key)
        scenario:
          let ws = await newNavi(config(ca)).websocket(
            scheme & "://127.0.0.1:" & $port & "/")
          check (await ws.receive()).data == "one"
          var reader: WsReader
          if how == "mid-message":
            check (await ws.receive()).data == "two"
            reader = await ws.stream()            # "a" has been read, and is not asked for
          if how == "abort": await ws.abort()
          else: await ws.close()
          let heirs = startHeirs()
          for _ in 1 .. 3:
            check failureOfGet(await ws.receive()) == closedErr
            check failureOfGet(await ws.stream()) == closedErr
            if reader != nil: check failureOfGet(await reader.readChunk()) == closedErr
          check failureOf(await ws.send("x")) == "navi: send on a closed WebSocket"
          check failureOf(await ws.ping()) == "navi: ping on a closed WebSocket"
          let why = failureOf:
            ws.stream(w): await w.write("x")
          check why == "navi: write on a closed WebSocket"
          await ws.close()
          await ws.abort()
          await ws.close()
          check heirs.strayBytes == 0
        joinThread(th)
        # (the ping before "two" was answered)
        check sent.take().opcodes == (case how
                               of "close": @[opClose]
                               of "abort": newSeq[Opcode]()
                               else: @[opPong, opClose])

  test "the end of the connection should be reported once":
    var th: Thread[WsSrv]
    var port: int
    var sawEof = false
    startWsMisbehave(th, port, sawEof)
    scenario:
      let ws = await newNavi().websocket("ws://127.0.0.1:" & $port & "/")
      await ws.send("eofnow")
      let last = await ws.receive()
      check last.kind == wmClose
      check last.closeCode == closeAbnormal
      check failureOfGet(await ws.receive()) == closedErr
    joinThread(th)

  when backendName != "sync":
    test "a receive that is under way should end with it":
      for streamed in [false, true]:
        for abort in [false, true]:
          for (read, keepAlive) in [(0, 0), (20_000, 0), (0, 20_000)]:
            checkpoint $(streamed, abort, read, keepAlive)
            var th: Thread[WsSrv]
            var port: int
            startWsSilent(th, port)
            scenario:
              let ws = await newNavi(config("", read)).websocket(
                "ws://127.0.0.1:" & $port & "/", keepAlive = keepAlive)
              proc take(): Future[string] {.async.} =
                try:
                  if streamed: discard await ws.stream()
                  else: discard await ws.receive()
                except IOError as e: return e.msg.splitLines[0]
              let pending = take()
              await sleepAsync(20.ms)
              check not pending.finished
              if abort: await ws.abort()
              else: await ws.close()
              check (await pending.within(3000)) == closedErr
              check failureOfGet(await ws.receive()) == closedErr
            joinThread(th)

    for tls in [false, true]:
      for how in ["close", "abort"]:
        test how & " under sends that are stuck should end them, tls: " & $tls:
          let ca = testPki().path("ca")
          var th: Thread[WsSrv]
          var port: int
          if tls: startWsDeaf(th, port, testPki().path("valid"), testPki().dir / "leaf.key")
          else: startWsDeaf(th, port)
          scenario:
            let ws = await newNavi(config(ca)).websocket(
              (if tls: "wss" else: "ws") & "://127.0.0.1:" & $port & "/")
            proc push(size: int): Future[string] {.async.} =
              try: await ws.send(newString(size), binary = true)
              except CatchableError as e: return e.msg
            let sends = @[push(24 shl 20), push(100), push(24 shl 20)]
            check (await ws.receive().within(5000)).data == "0"   # and its ping is answered
            check not sends[0].finished
            if how == "abort": await ws.abort().within(5000)
            else: await ws.close().within(5000)
            let heirs = startHeirs()
            for s in sends: check (await s.within(3000)).len > 0
            await sleepAsync(100.ms)
            check heirs.strayBytes == 0
          joinThread(th)
