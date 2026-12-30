## Shared spec: what the h2 mux says became of a request, and the order in which bytes go
## out. Instantiated by test_h2_outcome.nim (asyncdispatch) and test_h2_outcome_chronos.nim,
## which import their backend as `be` and its mux, and define `backendName`, `pause(ms)` and `socket(conn)`.
## The peer (support_h2blocked) stops reading, so that the client's write is stuck.

const bigBody = 24 shl 20            # more than the peer's first window

proc connectMux(port: int, keepAliveMs = 0): Future[H2Mux] {.async.} =
  let conn = await be.connect("127.0.0.1", port, false, TlsConfig(), ProxyTarget())
  smallSendBuffer(conn.socket)
  return await newH2Mux(conn, keepAliveMs = keepAliveMs)

proc hdrs(verb: string): seq[(string, string)] =
  @[(":method", verb), (":scheme", "http"), (":authority", "127.0.0.1"), (":path", "/")]

template outcome(asked: untyped): string =
  ## What `asked` gave, or the name of the error.
  block:
    var res = ""
    try: res = asked
    except CatchableError as e: res = $e.name
    res

suite "h2 outcome of a request, " & backendName:
  test "a response that comes before the body is out should be returned":
    # The request used to fail with an error that lets any method be sent again.
    for streamed in [false, true]:
      checkpoint $streamed
      var th: Thread[BlockedPeer]
      let port = startBlocked(th, beEarly)
      proc run(): Future[(string, bool)] {.async.} =
        let mux = await connectMux(port)
        var left = bigBody div (1 shl 20)
        let producer =
          if streamed: BodyProducer(proc(): string =
            if left > 0:
              dec left
              result = newString(1 shl 20))
          else: nil
        proc ask(): Future[string] {.async.} =
          let r = await mux.request(hdrs("POST"), if streamed: "" else: newString(bigBody),
                                    bodyStream = producer)
          return $r.status & " " & r.body
        let asking = ask()
        untilStuck mux
        result[1] = asking.finished          # it does not wait for the stuck write
        resume()
        result[0] = outcome(await asking)
        await mux.close()
      check (waitFor run()) == ("200 early", true)
      joinThread(th)
      check opened.load == 1

  test "one that is on its way when the connection dies may have been processed":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th, beReset)
    proc run(): Future[string] {.async.} =
      let mux = await connectMux(port)
      proc ask(): Future[string] {.async.} =
        return $(await mux.request(hdrs("POST"), newString(bigBody))).status
      let asking = ask()
      untilStuck mux
      resume()
      result = outcome(await asking)
      await mux.close()
    check (waitFor run()) == "KeepAliveRaceError"   # not `UnprocessedError`
    joinThread(th)

  test "the keepalive should leave an upload alone while the peer takes it":
    # The PING, and then its answer, come behind what the kernel has buffered. The interval
    # is longer than the peer's kernel takes nothing for: macOS does it in large steps.
    var th: Thread[BlockedPeer]
    let port = startBlocked(th, beSlow)
    proc run(): Future[string] {.async.} =
      let mux = await connectMux(port, keepAliveMs = 1200)     # (it takes over 5 s)
      proc ask(): Future[string] {.async.} =
        return $(await mux.request(hdrs("POST"), newString(8_000_000))).status
      result = outcome(await ask())
      await mux.close()
    check (waitFor run()) == "200"
    joinThread(th)

  test "the keepalive should notice a peer that says nothing, in the middle of an upload":
    for reads in [false, true]:              # (if it still reads, only the PING is left)
      checkpoint "reads: " & $reads
      var th: Thread[BlockedPeer]
      let port = startBlocked(th, if reads: beSilent else: beReset)
      proc run(): Future[(string, bool)] {.async.} =
        let mux = await connectMux(port, keepAliveMs = 300)
        proc ask(): Future[string] {.async.} =
          return $(await mux.request(hdrs("POST"), newString(bigBody))).status
        let asking = ask()
        if reads: resume()
        let t0 = getMonoTime()
        let got = outcome(await asking)
        result = (got, (getMonoTime() - t0).inMilliseconds < 8000)
        resume()
        await mux.close()
      check (waitFor run()) == ("KeepAliveRaceError", true)
      joinThread(th)

  test "a request should count as sent once it is written, not before":
    # The last piece of the body is framed, but the kernel cannot take all of it. How much
    # it takes depends on the system, so the size grows by less than one piece at a time
    # until that is so.
    for how in [beServe, beReset, beLate]:
      checkpoint $how
      var hit = false
      for size in countup(100_000, 3_000_000, 150_000):
        var th: Thread[BlockedPeer]
        let port = startBlocked(th, how)
        proc run(): Future[array[3, bool]] {.async.} =
          let mux = await connectMux(port)
          discard await mux.request(hdrs("GET"), "")        # the window is there by then
          let st = mux.openRequest(hdrs("POST"), newString(size))
          let written = mux.requestWritten(st)
          untilStuck mux
          result[0] = mux.requestFramed(st)
          result[1] = written.finished
          resume()
          if how == beLate and not result[1]:
            await mux.awaitHeaders(st)
            result[1] = written.finished       # nor does the end of the stream tell
          result[2] = await written
          await mux.close()
        let (framed, early, whole) = (let r = waitFor run(); (r[0], r[1], r[2]))
        joinThread(th)
        checkpoint $size & ": " & $(framed, early, whole)
        if framed and not early:
          hit = true
          check whole == (how == beServe)
          break
      check hit

  test "an error of the producer should keep its type":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th)
    proc run(): Future[(string, bool)] {.async.} =
      let mux = await connectMux(port)
      proc ask(): Future[string] {.async.} =
        return $(await mux.request(hdrs("POST"), "", bodyStream = BodyProducer(proc(): string =
          raise newException(KeyError, "no more")))).status
      result[0] = outcome(await ask())
      result[1] = mux.canReuse               # only the stream is gone
      await pause(50)                        # for the reset
      await mux.close()
    check (waitFor run()) == ("KeyError", true)
    joinThread(th)
    check resetSeen.load == 1

proc connectTunnel(port: int): Future[H2Mux] {.async.} =
  let conn = await be.connect("127.0.0.1", port, false, TlsConfig(), ProxyTarget())
  smallSendBuffer(conn.socket)
  return await newH2TunnelMux(conn)

suite "h2 tunnel sends, " & backendName:
  test "bytes should arrive in the order of the sends, whenever the window opens":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th, tunnel = true)
    proc run() {.async.} =
      let mux = await connectTunnel(port)
      let tunnel = await mux.openConnect(hdrs("CONNECT"))
      let first = mux.tunnelSend(tunnel, repeat('a', bigBody))
      untilStuck mux
      let second = mux.tunnelSend(tunnel, repeat('b', 1000))
      let third = mux.tunnelSend(tunnel, repeat('c', 1000))
      await pause(50)
      widenWindow()                          # with the first one's tail still to be sent
      await pause(200)
      resume()
      await first
      await second
      await third
      await mux.tunnelClose(tunnel)
      await mux.close()
    waitFor run()
    joinThread(th)
    check runs.load == 123
    check tunnelBytes.load == bigBody + 2000

  test "what waits should hear that the connection was closed, not the client":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th, tunnel = true)
    proc run(): Future[array[2, string]] {.async.} =
      let mux = await connectTunnel(port)
      let tunnel = await mux.openConnect(hdrs("CONNECT"))
      proc said(work: Future[void]): Future[string] {.async.} =
        try: await work
        except CatchableError as e: return e.msg.splitLines[0]
      proc receive() {.async.} = discard await mux.tunnelRecv(tunnel)
      let sending = said(mux.tunnelSend(tunnel, repeat('a', bigBody)))
      let receiving = said(receive())
      untilStuck mux
      await mux.close()
      result = [await sending, await receiving]
      resume()
    let got = waitFor run()
    joinThread(th)
    check got == ["navi: connection closed", "navi: connection closed"]

  test "a send that did not go out should say so":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th, beReset, tunnel = true)
    proc run(): Future[array[3, string]] {.async.} =
      let mux = await connectTunnel(port)
      let tunnel = await mux.openConnect(hdrs("CONNECT"))
      proc send(data: string): Future[string] {.async.} =
        await mux.tunnelSend(tunnel, data)
        return "sent"
      let first = send(repeat('a', bigBody))
      untilStuck mux
      let second = send("b")
      await pause(50)
      resume()
      result[0] = outcome(await first)
      result[1] = outcome(await second)
      result[2] = outcome(await send("c"))
      await mux.close()
    check (waitFor run()) == ["IOError", "IOError", "IOError"]
    joinThread(th)

  test "a reset of the stream should not fail a send that is being written":
    # As in "a request should count as sent": the size grows until the write is stuck.
    # Which of the two the client hears of first, the reset or the end of its write, is up
    # to the system, so it must not matter.
    proc run(port, size: int): Future[(bool, seq[string])] {.async.} =
      let mux = await connectTunnel(port)
      let tunnel = await mux.openConnect(hdrs("CONNECT"))
      proc send(): Future[string] {.async.} =
        await mux.tunnelSend(tunnel, repeat('a', size))
        return "sent"
      let sending = send()
      untilStuck mux
      result[0] = not sending.finished
      widenWindow()                          # resets the stream
      result[1].add outcome(await mux.tunnelRecv(tunnel))
      result[1].add outcome(await mux.tunnelRecv(tunnel))
      if size < bigBody: result[1].add $sending.finished
      resume()
      result[1].add outcome(await sending)
      await mux.close()
    var hit = false
    for size in countup(100_000, 3_000_000, 150_000):
      var th: Thread[BlockedPeer]
      let port = startBlocked(th, beResetStream, tunnel = true)
      let (stuck, said) = waitFor run(port, size)
      joinThread(th)
      checkpoint $size & ": " & $said
      if stuck:
        hit = true
        check said == ["late", "IOError", "false", "sent"]
        break
    check hit
    var th: Thread[BlockedPeer]              # and here most of it was never framed
    let port = startBlocked(th, beResetStream, tunnel = true)
    check (waitFor run(port, bigBody)) == (true, @["late", "IOError", "IOError"])
    joinThread(th)
