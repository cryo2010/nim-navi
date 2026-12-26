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

const bigBody = 24 shl 20            # more than the peer's first window

proc post(): seq[(string, string)] =
  @[(":method", "POST"), (":scheme", "http"), (":authority", "127.0.0.1"), (":path", "/")]

proc outcome(mux: H2Mux, body: string, abort: CancelToken = nil): Future[string] {.async.} =
  ## The status, or the name of the error. The body is made here, so nothing else holds it.
  try: result = $(await mux.request(post(), body, abort = abort)).status
  except CatchableError as e: result = $e.name

template eventually(cond: untyped) =
  for _ in 1 .. 1000:
    if cond: break
    await pause(5)
  doAssert cond

template untilStuck(mux: H2Mux) =
  ## Until the first request's write is stuck: the kernel takes some of it even while the
  ## peer does not read, and until then another request can still go out.
  eventually blocked.load
  var framed = -1
  while framed != mux.h2.bodySent(1):
    framed = mux.h2.bodySent(1)
    await pause(100)

suite "h2 requests in line behind a write that is stuck, " & backendName:
  test "one that is given up should send nothing, not even what the window lets go":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th)
    proc run(): Future[(string, bool, string)] {.async.} =
      let mux = await connectMux(port)
      let first = mux.outcome(repeat('a', bigBody))
      untilStuck mux
      let abort = newCancelToken()
      let given = mux.request(post(), repeat('b', 100_000), abort = abort)
      await pause(100)
      widenWindow()                          # `feed` may now frame what is staged
      await pause(200)
      giveUp(given, abort)
      await pause(50)
      let last = mux.outcome("c")
      result[1] = given.finished             # it does not wait for the stuck write
      resume()
      result[0] = await first
      result[2] = await last
      try: discard await given
      except CatchableError: discard
      await mux.close()
    check (waitFor run()) == ("200", true, "200")
    joinThread(th)
    check opened.load == 2
    check violations.load == 0

  test "giving up the one that is being written should not let the others past it":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th)
    proc run(): Future[string] {.async.} =
      let mux = await connectMux(port)
      let abortFirst, abortSecond = newCancelToken()
      let first = mux.request(post(), repeat('a', bigBody), abort = abortFirst)
      untilStuck mux
      let second = mux.request(post(), "b", abort = abortSecond)
      await pause(50)
      giveUp(first, abortFirst)
      await pause(50)
      giveUp(second, abortSecond)
      await pause(50)
      let last = mux.outcome("c")
      widenWindow()
      resume()
      result = await last
      for f in [first, second]:
        try: discard await f
        except CatchableError: discard
      await mux.close()
    check (waitFor run()) == "200"
    joinThread(th)
    check opened.load == 2                   # the first and the last
    check resetSeen.load == 1
    check violations.load == 0

  test "one that nobody gave up should say what became of the connection":
    # It was never sent, so it may be replayed, unless the client itself is closed.
    for (how, expected) in [("reset", "UnprocessedError"),
                            ("closed", "ClientClosedError")]:
      checkpoint how
      var th: Thread[BlockedPeer]
      let port = startBlocked(th, beReset)
      proc run(): Future[array[3, string]] {.async.} =
        let mux = await connectMux(port)
        let first = mux.outcome(repeat('a', bigBody))
        untilStuck mux
        let second = mux.outcome("b")
        proc headers(): Future[string] {.async.} =
          try: discard await mux.sendAndReadHeaders(hdrs(), "")
          except CatchableError as e: return $e.name
        let third = headers()
        await pause(50)
        if how == "closed": await mux.close(clientClosed = true)
        resume()
        for i, f in [first, second, third]: result[i] = await f
        await mux.close()
      let got = waitFor run()
      joinThread(th)
      check got[0] == (if how == "closed": "ClientClosedError" else: "KeepAliveRaceError")
      check got[1] == expected
      check got[2] == expected
      check opened.load == 1

  test "one that waits for a free stream should let go of its body when given up":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th, streams = 1)
    proc run(): Future[(int, string)] {.async.} =
      let mux = await connectMux(port)
      await pause(50)                        # the peer's SETTINGS
      let abortFirst = newCancelToken()
      let first = mux.request(post(), repeat('a', bigBody), abort = abortFirst)
      untilStuck mux
      let before = getOccupiedMem()
      let abort = newCancelToken()
      var waiting: seq[Future[string]]
      for _ in 0 ..< 20: waiting.add mux.outcome(repeat('b', 1 shl 20), abort)
      let next = mux.outcome("next")
      await pause(50)
      for f in waiting: giveUp(f, abort)
      await pause(50)
      for f in waiting: doAssert f.finished
      waiting.setLen(0)
      when defined(gcOrc): GC_fullCollect()
      result[0] = (getOccupiedMem() - before) shr 20
      doAssert not next.finished
      giveUp(first, abortFirst)              # its turn goes to the one still waiting
      await pause(50)
      widenWindow()
      resume()
      result[1] = await next
      try: discard await first
      except CatchableError: discard
      await mux.close()
    let (heldMb, next) = waitFor run()
    joinThread(th)
    check heldMb < 5
    check next == "200"
    check opened.load == 2

  test "a connection that another replaces should finish its streams, then close":
    var th: Thread[BlockedPeer]
    let port = startBlocked(th)
    proc run(): Future[(string, bool)] {.async.} =
      let mux = await connectMux(port)
      let first = mux.outcome(repeat('a', bigBody))
      untilStuck mux
      mux.retire()
      doAssert not mux.canReuse
      await pause(50)
      widenWindow()
      resume()
      result[0] = await first
      eventually hungUp.load
      result[1] = true
    check (waitFor run()) == ("200", true)
    joinThread(th)                           # nobody called `close`
