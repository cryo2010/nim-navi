## A complete h2 response whose body is already queued must survive the server closing
## the connection right after sending it (#461 round 2). The drain budget's yield lets
## the mux reader see the EOF while a puller is still working through the queue; the
## puller must still get every queued byte, and fail only for a stream that did not
## end cleanly, once its queue is empty.
##
## Included by `test_h2_close_drain` (asyncdispatch) and `test_h2_close_drain_chronos`,
## which define `connectMux`, `napMs`, `backendName` and `basePort`. Adapted from the
## #461 review's repro.
import std/[deques, importutils, monotimes, tables, times, strutils]

const bodyBytes = 2_000_000
const topUp = 4 * 1024 * 1024   # read this much, and the mux writes a WINDOW_UPDATE

proc spin(us: int) =
  let t = getMonoTime()
  while (getMonoTime() - t).inMicroseconds < us: discard

proc closeHeaders(): seq[(string, string)] =
  @[(":method", "GET"), (":scheme", "http"), (":authority", "127.0.0.1"), (":path", "/x")]

proc runCase(port: int, goaway: bool, spinUs: int, awaitMs = 0,
             endStream = true, reset = false, size = bodyBytes, held: ptr int = nil):
             (int, string) =
  var th: Thread[ClosePeerArg]
  createThread(th, runClosePeer, (port, size, 150, goaway, endStream, reset))
  proc run(): Future[(int, string)] {.async.} =
    let mux = await connectMux(port)
    let sid = await mux.sendAndReadHeaders(closeHeaders(), "")
    await napMs(60)        # whole body queued, peer still open (closes at ~150 ms)
    var got = 0
    var err = ""
    try:
      while true:
        let c = await mux.readChunk(sid)
        if c.len == 0: break
        got += c.len
        if reset and got < topUp and got + c.len >= topUp:
          spin(300_000)     # the reset comes now, and the mux has no turn to see it
          held[] = got        # with what it has read and not handed out yet:
          privateAccess(H2Mux)
          for queued in mux.recvq.getOrDefault(sid): held[] += queued.len
        spin(spinUs)        # a CPU-bound consumer (parse/hash), no await
        if awaitMs > 0: await napMs(awaitMs)
    except CatchableError as e:
      err = e.msg
    try: await mux.close() except CatchableError: discard
    return (got, err)
  result = waitFor run()
  joinThread(th)

suite "h2 complete response vs server close (" & backendName & ")":
  test "EOF after the full body, CPU-bound consumer":
    let (got, err) = runCase(basePort, false, 2000)
    checkpoint "got=" & $got & " err=" & err
    check got == bodyBytes
    check err == ""
  test "GOAWAY + EOF after the full body, CPU-bound consumer":
    let (got, err) = runCase(basePort + 1, true, 2000)
    checkpoint "got=" & $got & " err=" & err
    check got == bodyBytes
    check err == ""
  test "EOF after the full body, consumer that awaits between chunks":
    let (got, err) = runCase(basePort + 2, false, 0, 3)
    checkpoint "got=" & $got & " err=" & err
    check got == bodyBytes
    check err == ""
  test "EOF with no END_STREAM: every queued byte, then the connection error":
    # A tunnel peer's last frames (a WebSocket Close) must reach the consumer before
    # the connection death does.
    let (got, err) = runCase(basePort + 3, false, 0, 3, endStream = false)
    checkpoint "got=" & $got & " err=" & err
    check got == bodyBytes
    check err.startsWith("navi: http/2 connection closed")  # asyncdispatch appends
                                                            # the async traceback
  when defined(posix):
    test "a reset seen first by the client's own write: all that was read is delivered":
      # Not all that was sent: a reset discards what is still in a buffer on either side.
      var held = 0
      const size = 7_000_000
      let (got, err) = runCase(basePort + 4, false, 0, endStream = false, reset = true,
                               size = size, held = addr held)
      checkpoint "got=" & $got & " held=" & $held & " err=" & err
      check got >= held
      check err.len > 0
