## Fuzz target: the WebSocket codec, for what a server sends.
##
## The first byte picks one of three inputs: the raw bytes of a connection, a script of
## frames (which gets to sizes that raw bytes never reach), or the head of a handshake
## response. What holds for any frames:
##
## - In one piece and in many they give the same messages and the same error.
## - No message is larger than `maxMessageBytes`, no text or close reason is invalid UTF-8,
##   and no reply is larger than a control frame can hold.
## - Read in pieces (`nextPiece`, as `stream()` does), also from the middle of a message,
##   they give the same messages.
import std/strutils
import navi/proto/ws
import navi/core/headers
include ./fuzzlib

type
  Event = tuple[kind: WsMessageKind, data: string, code: uint16]
  Outcome = object
    events: seq[Event]
    pongs: seq[string]
    error: string

proc `$`(o: Outcome): string =
  ## Without the payloads, which may be large.
  for (kind, data, code) in o.events:
    result.add $kind & " " & $code & " " & $data.len & " bytes " &
      data.substr(0, 20).escape & "; "
  result.add $o.pongs.len & " pongs; " & o.error

proc collect(a: var WsAssembler, f: var Frame, o: var Outcome): bool =
  ## Give a frame to the assembler. False after a close, where a client stops reading.
  let r = a.offer(move f)
  case r.reply
  of wrPong: o.pongs.add r.replyPayload
  of wrCloseEcho, wrNone: discard
  doAssert r.replyPayload.len <= 125, "a reply that no control frame can hold"
  if r.ready: o.events.add (r.message.kind, r.message.data, r.message.closeCode)
  not (r.ready and r.message.kind == wmClose)

template guarded(o: var Outcome, body: untyped) =
  try: body
  except ValueError as e: o.error = $e.name & " " & $closeCodeFor(e)
  except WsMessageTooLarge as e: o.error = $e.name & " " & $closeCodeFor(e)

proc messages(wire: string, seed, limit: int, split, client: bool): Outcome =
  var d: WsDecoder
  var a: WsAssembler
  var f: Frame
  var open = true
  template take(piece: string) =
    d.feed(piece)
    while open and d.next(f, limit, a.held, rejectMasked = client):
      open = a.collect(f, result)
    if not open: return
  result.guarded:
    if split:
      for piece in wire.slices(seed): take(piece)
    else: take(wire)

proc inPieces(wire: string, seed, switchAt: int): Outcome =
  ## As `stream()` reads, from the `switchAt`th read of the connection on.
  var d: WsDecoder
  var a: WsAssembler
  var f: Frame
  var kind: WsMessageKind
  var data = ""
  var inMessage, streaming = false
  var utf8: WsUtf8Scanner
  var reads = 0
  result.guarded:
    for piece in wire.slices(seed):
      d.feed(piece)
      inc reads
      if not streaming and reads > switchAt:
        streaming = true
        inMessage = a.handOver(kind, data)
        if inMessage and kind == wmText and not utf8.scanUtf8(data): raise invalidText()
      if not streaming:
        while d.next(f, 0, a.held, rejectMasked = true):
          if not a.collect(f, result): return
        continue
      while d.nextPiece(f):
        doAssert f.payload.len <= maxPieceBytes, "a piece of " & $f.payload.len
        case f.opcode
        of opPing: result.pongs.add f.payload
        of opPong: discard
        of opClose:
          let (code, reason) = parseClose(f)
          result.events.add (wmClose, reason, code)
          return
        of opText, opBinary, opContinuation:
          if (f.opcode == opContinuation) != inMessage:
            raise newException(ValueError, "out of order")
          if not inMessage:
            kind = if f.opcode == opText: wmText else: wmBinary
            inMessage = true
          if kind == wmText and not utf8.scanUtf8(f.payload): raise invalidText()
          data.add f.payload
          if f.fin:
            if kind == wmText and utf8.midCodePoint: raise invalidText()
            result.events.add (kind, move data, 0'u16)
            data = ""
            inMessage = false

proc script(cur: var Cursor): string =
  ## Frames that are well formed, but need not follow each other in a valid order.
  const sizes = [0, 1, 125, 126, 127, 65535, 65536, 65537, 70_000]
  var total = 0
  while not cur.done and total < 150_000:
    let b = cur.nextByte
    const ops = [opText, opBinary, opContinuation, opContinuation, opPing, opPong, opClose,
                 opText]
    let op = ops[b and 7]
    let control = op in {opPing, opPong, opClose}
    var payload = cur.nextPart
    if control: payload.setLen(min(payload.len, 125))
    elif (b and 0x70) != 0 and payload.len > 0:
      payload = payload.repeat(sizes[((b shr 4) and 7) + 1] div payload.len + 1)
    total += payload.len
    let frame = encodeFrame(op, payload, masked = false, fin = control or (b and 8) != 0)
    # There and back, also with a mask.
    for coded in [frame, encodeFrame(op, payload, maskKey = "k\x00\xFFy")]:
      var d: WsDecoder
      d.feed(coded)
      var f: Frame
      doAssert d.next(f) and f.payload == payload and f.opcode == op, "round trip"
      doAssert d.buffered == 0 and not d.next(f), "bytes left over"
    result.add frame

proc strictError(wire: string, client: bool): bool =
  ## Whether the whole frames of `wire`, up to a close, break RFC 6455 5.2, 5.5 or 7.4.
  var i = 0
  while i + 2 <= wire.len:
    let (a, b) = (int(uint8(wire[i])), int(uint8(wire[i + 1])))
    let op = a and 15
    if (a and 0x70) != 0 or op in {3..7, 11..15} or (client and (b and 128) != 0): return true
    if op >= 8 and ((a and 128) == 0 or (b and 127) > 125): return true
    var n = uint64(b and 127)
    i += 2
    let more = if n == 126: 2 elif n == 127: 8 else: 0
    if i + more > wire.len: return false
    if more > 0:
      n = 0
      for k in 0 ..< more: n = (n shl 8) or uint64(uint8(wire[i + k]))
    i += more
    if (b and 128) != 0: i += 4
    if i > wire.len or n > uint64(wire.len - i): return false
    if op == 8:                                  # nothing after it counts
      if n == 1: return true
      if n >= 2 and (b and 128) == 0:
        let code = int(uint8(wire[i])) * 256 + int(uint8(wire[i + 1]))
        if not (code in 1000 .. 1003 or code in 1007 .. 1014 or code in 3000 .. 4999): return true
      return false
    i += int(n)
  false

proc checkFrames(wire: string, seed, limit: int, client: bool) =
  let whole = messages(wire, seed, limit, split = false, client)
  let pieces = messages(wire, seed, limit, split = true, client)
  doAssert whole == pieces, "the split changes the messages:\n" & $whole & "\n" & $pieces
  if wire.strictError(client): doAssert whole.error.len > 0, "accepted what RFC 6455 forbids"
  for i, (kind, data, code) in whole.events:
    if limit > 0 and kind != wmClose: doAssert data.len <= limit, "message over maxMessageBytes"
    if kind != wmBinary: doAssert strictUtf8(data), "invalid UTF-8"
    if kind == wmClose:
      doAssert i == whole.events.high
      if code != closeNoStatus: checkClose(code, data)      # what came may be sent, too
  if client and limit == 0:
    let streamed = inPieces(wire, seed, switchAt = seed mod 4)
    if whole.error.len == 0 and streamed.error.len == 0:
      doAssert whole == streamed, "streaming changes the messages:\n" & $whole & "\n" & $streamed
    else:
      # Only a streaming reader finds invalid text, or a continuation of nothing, before the
      # frame or the message has ended, and only it takes a frame of any size. All messages
      # up to there are the same.
      let n = min(streamed.events.len, whole.events.len)
      doAssert streamed.events[0 ..< n] == whole.events[0 ..< n]
      if whole.error.len == 0:
        doAssert streamed.error in ["WsInvalidUtf8 1007", "ValueError 1002"], streamed.error
        for (kind, _, _) in whole.events[n .. ^1]:
          doAssert kind == wmClose, "a message was refused:\n" & $whole & "\n" & $streamed

proc checkHead(head: string) =
  const key = "dGhlIHNhbXBsZSBub25jZQ=="                   # of RFC 6455 1.3
  let offered = initHeaders({"Sec-WebSocket-Protocol": "chat, superchat"})
  try:
    let answer = parseHandshake(head)
    for (k, v) in answer.headers.pairs: validateField("answer", k, v)
    if answer.validate101(key):
      doAssert head.startsWith("HTTP/1.1 101"), "accepted " & head.escape
      doAssert "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in head, "accepted without the accept value"
      proc has(name, token: string): bool =
        for item in answer.headers.getAll(name).join(",").split(','):
          if item.strip(chars = {' ', '\t'}).toLowerAscii == token: return true
      doAssert has("upgrade", "websocket") and has("connection", "upgrade"), "no upgrade"
      checkNegotiated(offered, answer.status, answer.headers)
      let chosen = answer.headers.getAll("sec-websocket-protocol").join(",").strip(
        chars = {' ', '\t', ','})
      doAssert chosen in ["", "chat", "superchat"], "subprotocol " & chosen.escape
      doAssert answer.headers.getAll("sec-websocket-extensions").join(",").strip(
        chars = {' ', '\t', ','}).len == 0, "an extension that was not offered"
  except WsHandshakeError: discard

fuzzMain:
  doAssert encodeFrame(opPing, "") != encodeFrame(opPing, ""), "the mask is not random"
  var cur = Cursor(data: input)
  let opts = cur.nextByte
  let seed = splitSeed(input)
  let limit = [0, 0, 1, 1000][(opts shr 2) and 3]
  let client = (opts and 16) == 0
  case opts and 3
  of 0, 1: checkFrames(input.substr(1), seed, limit, client)
  of 2: checkFrames(cur.script, seed, limit * 100, client)
  else: checkHead(input.substr(1))
