## Shared spec: a stream whose request was given up is reset and gives back its slot.
## Instantiated by test_h2_give_up.nim (asyncdispatch) and test_h2_give_up_chronos.nim,
## which import their backend as `be` and its mux with `{.all.}`, and define
## `backendName`, `byCancel` (how a request is given up) and `pause(ms)`. The peer never answers a request.

proc hdrs(): seq[(string, string)] =
  @[(":method", "GET"), (":scheme", "http"), (":authority", "127.0.0.1"), (":path", "/")]

proc connectMux(port: int): Future[H2Mux] {.async.} =
  let conn = await be.connect("127.0.0.1", port, false, TlsConfig(), ProxyTarget())
  return await newH2Mux(conn)

template giveUp(fut, abort: untyped) =
  when byCancel: fut.cancelSoon()
  else: abort.cancel()

suite "h2 streams that are given up, " & backendName:
  test "one that waits for its response should be reset, whichever way it is read":
    for headersOnly in [false, true]:
      var th: Thread[PeerArg]
      var port = 0
      startPeer(th, port, true)
      proc run(): Future[array[4, int]] {.async.} =
        let mux = await connectMux(port)
        let abort = newCancelToken()
        var failed = false
        proc ask() {.async.} =
          try:
            if headersOnly: discard await mux.sendAndReadHeaders(hdrs(), "", abort = abort)
            else: discard await mux.request(hdrs(), "", abort = abort)
          except CatchableError: failed = true
        let asking = ask()
        await pause(100)
        result[0] = mux.activeStreams
        giveUp(asking, abort)
        await pause(100)
        result[1] = mux.activeStreams
        result[2] = ord(failed)
        result[3] = ord(mux.canReuse)       # the connection serves others still
        await mux.close()
      check (waitFor run()) == [1, 0, 1, 1]
      joinThread(th)
      check headersSeen.load == 1
      check resetsSeen.load == 1

  test "one that has not been written yet should never be":
    var th: Thread[PeerArg]
    var port = 0
    startPeer(th, port, true)
    proc run(): Future[bool] {.async.} =
      let mux = await connectMux(port)
      await pause(50)
      let abort = newCancelToken()
      let t0 = getMonoTime()                 # so that the write waits for a turn first
      while (getMonoTime() - t0).inMicroseconds <= naviFairSliceUs: discard
      proc ask() {.async.} =
        try: discard await mux.request(hdrs(), "", abort = abort)
        except CatchableError: discard
      let asking = ask()
      let parked = not asking.finished
      giveUp(asking, abort)
      await pause(100)
      doAssert mux.activeStreams == 0 and mux.canReuse
      result = parked
      await mux.close()
    check waitFor run()
    joinThread(th)
    check headersSeen.load == 0
    check resetsSeen.load == 0             # it would be a connection error
