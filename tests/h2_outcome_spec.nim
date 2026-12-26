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
      let mux = await connectMux(port, keepAliveMs = 700)
      proc ask(): Future[string] {.async.} =
        return $(await mux.request(hdrs("POST"), newString(4_000_000))).status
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
