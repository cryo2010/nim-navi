## navi/js WebSocket client for the interop test. Connects to the native server,
## exercises text/binary/close and the streaming reader's `closeCode` (an explicit
## code, a codeless close, and an abrupt drop), and asserts the results. A failed
## assert rejects the promise, which exits Node non-zero.
##
## `binaryRound` is the byte-exactness guard for the bulk Uint8Array <-> Nim string
## conversions in backend/jsws (#412): every byte value 0..255, and a message far
## larger than one frame, must round-trip unchanged in both directions. A mangled
## conversion still compiles, so it has to be run under Node.
import std/strutils
import navi/js

const
  base = "ws://127.0.0.1:9500"
  explicitCode = 4001'u16     ## matches jsws_server.nim

proc allBytes(): string =
  ## Every byte value 0..255, once.
  result = newString(256)
  for i in 0 .. 255: result[i] = char(i)

proc binaryRound(api: Navi) {.async.} =
  ## Byte-exact binary echo: the Nim string -> Uint8Array send and the
  ## ArrayBuffer -> Nim string receive must both be lossless for every byte value.
  let ws = await api.websocket(base & "/chat")

  let small = allBytes()
  await ws.send(small, binary = true)
  let m1 = await ws.receive()
  doAssert m1.kind == wmBinary, "expected binary, got " & $m1.kind
  doAssert m1.data.len == 256, "256-byte echo length: " & $m1.data.len
  for i in 0 .. 255:
    doAssert ord(m1.data[i]) == i,
      "byte " & $i & " came back as " & $ord(m1.data[i])

  # A message well past a single small frame, with the pattern crossing every
  # 256-byte boundary, so a chunked or truncated conversion cannot hide.
  const bigLen = 256 * 256          # 64 KiB: extended frame length on the wire
  var big = newString(bigLen)
  for i in 0 ..< bigLen: big[i] = char(i mod 256)
  await ws.send(big, binary = true)
  let m2 = await ws.receive()
  doAssert m2.kind == wmBinary, "expected binary, got " & $m2.kind
  doAssert m2.data.len == bigLen, "64 KiB echo length: " & $m2.data.len
  for i in 0 ..< bigLen:
    doAssert ord(m2.data[i]) == i mod 256,
      "big byte " & $i & " came back as " & $ord(m2.data[i])

  # Several messages in flight at once: they queue, and `receive` must pop them
  # in arrival order (the queue is a deque, popped from the head).
  for n in 0 .. 4:
    await ws.send("q" & $n & ":" & small, binary = true)
  for n in 0 .. 4:
    let m = await ws.receive()
    doAssert m.kind == wmBinary, "queued message " & $n & ": " & $m.kind
    let want = "q" & $n & ":" & small
    doAssert m.data == want, "queued message " & $n & " out of order or corrupted"

  await ws.close()

proc echoRound() {.async.} =
  # (`sock`, since `stream` once compiled with a variable called `ws` only)
  let prefixed = newNavi()
  prefixed.config.prefixUrl = base
  let sock = await prefixed.websocket("/chat")

  sock.stream(writer): await writer.write("hello from navi/js")
  let m1 = await sock.receive()
  doAssert m1.kind == wmText, "expected text"
  doAssert m1.data == "hello from navi/js", "text echo mismatch: " & m1.data

  await sock.send("\x01\x02\x03\xff", binary = true)
  let m2 = await sock.receive()
  doAssert m2.kind == wmBinary, "expected binary"
  doAssert m2.data.len == 4, "binary length mismatch: " & $m2.data.len

  var late: WsWriter
  sock.streamBinary(writer):             # (the server echoes frames, and this is one)
    await writer.write("ab")
    await writer.write("cd")
    late = writer
  let m3 = await sock.receive()
  doAssert m3.kind == wmBinary and m3.data == "abcd", "streamed out: " & m3.data
  var refused = false
  try: await late.write("lost")          # the message has been sent
  except IOError: refused = true
  doAssert refused, "a write after the block must raise"

  proc leavesEarly() {.async.} =       # the message is sent all the same
    sock.stream(writer):
      await writer.write("early")
      if sock != nil: return
  await leavesEarly()
  doAssert (await sock.receive()).data == "early"
  var own = ""
  try:
    sock.stream(writer):                # and here it is not
      await writer.write("never sent")
      raise newException(KeyError, "own")
  except KeyError as e: own = e.msg
  doAssert own == "own"

  # The reserved local-use codes may never be sent, as on the native clients.
  let open = await prefixed.websocket("/chat")
  var raised = false
  try: await open.close(closeNoStatus)
  except ValueError: raised = true
  doAssert raised, "close(closeNoStatus) must raise while the socket is open"

  await open.close()

proc closeCodeRound(api: Navi, path: string, want: uint16) {.async.} =
  ## Open `path`, poke the server so it runs its close scenario, and assert the
  ## code the streaming reader reports.
  let ws = await api.websocket(base & path)
  await ws.send("go")                      # the server closes once it sees this
  let r = await ws.stream()
  doAssert r.kind == wmClose,
    path & ": expected the stream to end in a close, got " & $r.kind
  doAssert r.closeCode == want,
    path & ": closeCode mismatch: got " & $r.closeCode & ", want " & $want
  doAssert (await r.readChunk()) == "", path & ": a close reader has no payload"
  # Mirroring the reported code back is a no-op once the socket is closed, even
  # for a reserved one (parity with the native clients' documented behaviour).
  await ws.close(r.closeCode)

proc failureOf(ws: WebSocket): Future[string] {.async.} =
  ## What the next `receive` raises.
  try: discard await ws.receive()
  except CatchableError as e: return e.msg

{.emit: """
const sockets = [];
globalThis.WebSocket = class extends globalThis.WebSocket {
  constructor(url) { super(url); sockets.push(this); }
};
""".}
proc lastState(): int {.importjs: "sockets[sockets.length - 1].readyState@".}
  ## Of the WebSocket opened last; 3 is closed.

proc pause(ms: int): Future[void] {.importjs: "new Promise(r => setTimeout(r, #))".}

proc closedRound(api: Navi) {.async.} =
  ## After a close there is nothing more to receive, whoever closed and whatever is
  ## queued, and nothing more to send. A `receive` that waits is told so.
  const closedErr = "navi: receive on a closed WebSocket"
  let ws = await api.websocket(base & "/chat")
  for i in 1 .. 3: await ws.send("m" & $i)
  doAssert (await ws.receive()).data == "m1"
  let left = await ws.stream()
  await pause(200)                         # the rest is queued by now
  await ws.close()
  for _ in 1 .. 2:
    let why = await failureOf(ws)
    doAssert why == closedErr, "a queued message after close: '" & why & "'"
  var why = ""
  try: discard await left.readChunk()
  except IOError as e: why = e.msg
  doAssert why == closedErr, "a buffered message after close: '" & why & "'"
  why = ""
  try: await ws.send("x")
  except IOError as e: why = e.msg
  doAssert why == "navi: send on a closed WebSocket", why

  let waiting = await api.websocket(base & "/chat")
  let pending = failureOf(waiting)
  await pause(20)
  await waiting.close()
  doAssert (await pending) == closedErr

  let bye = await api.websocket(base & "/close-code")
  await bye.send("go")
  let last = await bye.receive()
  doAssert last.kind == wmClose and last.closeCode == explicitCode
  doAssert last.data == "so long \xE2\x80\xA6", "the reason: '" & last.data & "'"      # (#612)
  doAssert (await failureOf(bye)) == closedErr

  # Codes that the runtime refuses used to leave the connection open for good.
  for code in [closeGoingAway, closeProtocolError]:
    let refused = await api.websocket(base & "/chat")
    await refused.close(code)
    await pause(200)
    doAssert lastState() == 3, "close(" & $code & ") left the connection open"
  let wordy = await api.websocket(base & "/chat")
  why = ""
  try: await wordy.close(closeNormal, repeat('x', 124))
  except ValueError as e: why = e.msg
  doAssert "over 123 bytes" in why, why
  template refused(call: untyped) =
    why = ""
    try: call
    except ValueError as e: why = e.msg
    doAssert why.len > 0
  refused: await wordy.send("caf\xe9")
  refused: await wordy.close(5000)
  refused: await wordy.close(closeNormal, "\xff")
  await wordy.send("still open")
  doAssert (await wordy.receive()).data == "still open"
  await wordy.close(closeNormal, repeat('x', 123))
  await pause(200)
  doAssert lastState() == 3

  let small = await api.websocket(base & "/chat", maxMessageBytes = 5)
  for i in 1 .. 3: await small.send("more than five")
  let first = await failureOf(small)
  doAssert "maxMessageBytes" in first
  doAssert (await failureOf(small)) == first

proc lastClosed(): Future[void] {.importjs: """((s) => s.readyState === 3 ||
  new Promise((done) => s.addEventListener('close', done)))(sockets[sockets.length - 1]@)""".}

proc brokenRound(api: Navi) {.async.} =      # #611
  ## An exception of the caller's in a block that streams a message closes the connection.
  type Breaks = enum inWriter, inReader, badText, badTextOnReturn, byDefect, readerDefect
  for how in Breaks:
    let ws = await api.websocket(base & "/chat")
    await ws.send("one")
    await ws.send("two")
    var why = ""
    proc returnsEarly() {.async.} =
      ws.stream(writer):
        await writer.write("caf\xe9")
        if ws != nil: return
    try:
      case how
      of inWriter:
        ws.stream(writer):
          await writer.write("x")
          raise newException(KeyError, "own")
      of inReader:
        let r = await ws.stream()
        r.each(chunk):
          if chunk.len > 0: raise newException(KeyError, "own")
      of badText:
        ws.stream(writer): await writer.write("caf\xe9")
      of badTextOnReturn: await returnsEarly()
      of byDefect:
        ws.stream(writer):
          await writer.write("x")
          raise newException(IndexDefect, "own")
      of readerDefect:
        let r = await ws.stream()
        r.each(chunk):
          if chunk.len > 0: raise newException(IndexDefect, "own")
    except KeyError: why = "KeyError"
    except ValueError: why = "ValueError"
    except IndexDefect: why = "IndexDefect"
    doAssert why == (case how
      of inWriter, inReader: "KeyError"
      of byDefect, readerDefect: "IndexDefect"
      else: "ValueError"), $how & " raised '" & why & "'"
    doAssert (await failureOf(ws)) == "navi: receive on a closed WebSocket", $how
    var refused = false
    try: await ws.send("x")
    except IOError: refused = true
    doAssert refused, $how & ": it still sends"
    await lastClosed()                       # hangs if the connection stays open
    await ws.close()

proc settled(work: Future[void]): Future[void] {.importjs: "#.then(() => {}, () => {})".}

proc laterError(work: Future[void]): Future[string] {.async.} =
  ## The type of the error in `work`, which is over before the `try` here begins.
  await settled(work)
  try: await work
  except CatchableError as e: return $e.name

proc untriedRound(api: Navi) {.async.} =
  ## An error raised while the program is in no `try` is still a Nim exception of its type.
  var ws = await api.websocket(base & "/chat")
  proc failsInBlock() {.async.} =
    ws.stream(writer):
      await writer.write("never sent")
      raise newException(KeyError, "own")
  proc writesLate() {.async.} =
    var late: WsWriter
    ws.stream(writer): late = writer
    await late.write("lost")
  let own = failsInBlock()
  doAssert (await laterError(own)) == "KeyError"
  ws = await api.websocket(base & "/chat")       # (the exception has closed the first)
  let lost = writesLate()
  doAssert (await laterError(lost)) == "IOError"
  let text = ws.send("caf\xe9")
  doAssert (await laterError(text)) == "ValueError"
  let code = ws.close(5000)
  doAssert (await laterError(code)) == "ValueError"
  await ws.close()

proc main() {.async.} =
  let api = newNavi()
  await api.untriedRound()
  await echoRound()
  await api.binaryRound()
  await api.closedRound()
  await api.brokenRound()
  await api.closeCodeRound("/close-code", explicitCode)
  await api.closeCodeRound("/close-nostatus", closeNoStatus)
  await api.closeCodeRound("/abrupt", closeAbnormal)
  echo "navi/js websocket ok"

discard main()
