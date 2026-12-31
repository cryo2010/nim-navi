## Sans-io HTTP/2 client connection tests, driven by simulated server frames.

import unittest
import std/[strutils, times]
import navi/proto/h2/[conn, frame, hpack]

proc serverResponse(streamId: uint32, status: string, headers: seq[HeaderPair],
                    body: string): string =
  ## Build a server-side HEADERS + DATA frame sequence for one stream.
  let enc = HpackEncoder()
  result = encodeHeaders(streamId,
    enc.encode(@[(":status", status)] & headers),
    endStream = false, endHeaders = true)
  result.add encodeData(streamId, body, endStream = true)

proc newServerConn(maxBody = 0): H2Conn =
  ## A connection that has already consumed the server's opening SETTINGS preface,
  ## so a test can feed response / control frames without re-sending it.
  result = initH2Conn(maxBody)
  discard result.feed(encodeSettings([]))

suite "h2 client connection":
  test "the h2 client should send the preface and SETTINGS":
    let c = newServerConn()
    let pre = c.preamble()
    check pre.startsWith(connectionPreface)
    var d: FrameDecoder
    d.feed(pre[connectionPreface.len ..< pre.len])
    var f: Frame
    check d.next(f)
    check f.typ == uint8(ftSettings)
    check d.next(f)
    check f.typ == uint8(ftWindowUpdate)

  test "the h2 client should encode a request as a HEADERS frame with pseudo-headers":
    let c = newServerConn()
    let id = c.openStream()
    check id == 1'u32
    let wire = c.encodeRequest(id, @[
      (":method", "GET"), (":scheme", "https"), (":path", "/"),
      (":authority", "example.com")], body = "")
    var d: FrameDecoder
    d.feed(wire)
    var f: Frame
    check d.next(f)
    check f.typ == uint8(ftHeaders)
    check (f.flags and flagEndStream) != 0
    check (f.flags and flagEndHeaders) != 0
    var dec = initHpackDecoder()
    check dec.decode(f.payload) == @[
      (":method", "GET"), (":scheme", "https"), (":path", "/"),
      (":authority", "example.com")]

  test "the h2 client should assemble a response and ACK control frames":
    let c = newServerConn()
    let id = c.openStream()
    var server = encodeSettings([])
    server.add serverResponse(id, "200", @[("content-type", "text/plain")], "hello")

    let toSend = c.feed(server)
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200
    check resp.body == "hello"
    check resp.headers == @[("content-type", "text/plain")]

    var d: FrameDecoder
    d.feed(toSend)
    var f: Frame
    check d.next(f)
    check f.typ == uint8(ftSettings)
    check (f.flags and flagAck) != 0

  test "the h2 client should assign odd, incrementing stream ids and reuse one connection":
    let c = newServerConn()
    let a = c.openStream()
    let b = c.openStream()
    check a == 1'u32
    check b == 3'u32
    # Two independent responses on the same connection.
    discard c.feed(serverResponse(a, "200", @[], "first"))
    discard c.feed(serverResponse(b, "201", @[], "second"))
    check c.streamDone(a)
    check c.streamDone(b)
    check c.takeResponse(a).body == "first"
    check c.takeResponse(b).body == "second"

  test "the h2 client should report a stream reset when the server sends RST_STREAM":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(encodeRstStream(id, 1))
    check c.streamDone(id)
    check c.streamReset(id)

  test "the connection should become unreusable after GOAWAY":
    let c = newServerConn()
    check c.canReuse()
    discard c.feed(encodeFrame(ftGoAway, 0, 0, "\x00\x00\x00\x00\x00\x00\x00\x00"))
    check c.goneAway
    check not c.canReuse()

  test "the h2 client should respond to a server PING with an ACK":
    let c = newServerConn()
    let toSend = c.feed(encodePing("01234567"))
    var d: FrameDecoder
    d.feed(toSend)
    var f: Frame
    check d.next(f)
    check f.typ == uint8(ftPing)
    check (f.flags and flagAck) != 0
    check f.payload == "01234567"

proc firstFrameOfType(s: string, typ: FrameType): bool =
  ## True if `s` contains a frame of the given type.
  var d: FrameDecoder
  d.feed(s)
  var f: Frame
  while d.next(f):
    if f.typ == uint8(typ): return true

suite "h2 client DoS limits":
  test "the h2 client should fail the connection on a CONTINUATION flood":
    let c = newServerConn()
    let id = c.openStream()
    # A HEADERS frame that never sets END_HEADERS, then a flood of CONTINUATION
    # frames on the same stream -- the shape of the HTTP/2 CONTINUATION flood. The
    # HEADERS opens the block first (RFC 9113 6.10), so the flood is what trips the cap.
    var toSend = c.feed(encodeHeaders(id, repeat("A", 16000), endStream = false, endHeaders = false))
    for _ in 0 ..< 80:                     # 80 x 16000 = 1.28 MB > the 1 MiB cap
      toSend.add c.feed(encodeContinuation(id, repeat("B", 16000), endHeaders = false))
    check c.connError.len > 0              # bounded, and fails the connection (GOAWAY) --
    check firstFrameOfType(toSend, ftGoAway)   # nothing else can arrive before the block ends

  test "header blocks that are over do not count towards that cap":
    let c = newServerConn()
    for _ in 1 .. 120:                     # 1.8 MB in all
      let id = c.openStream()
      discard c.feed(encodeHeaders(id, HpackEncoder().encode(
        [(":status", "200"), ("x", repeat("&", 15000))]), endStream = true, endHeaders = true))
      check c.takeResponse(id).status == 200
    check c.connError == ""

  test "so should a flood of empty CONTINUATION frames, also behind a stream that is gone":
    for gone in [false, true]:
      let c = newServerConn()
      let id = c.openStream()
      discard c.feed(encodeHeaders(id, "", endStream = false, endHeaders = false))
      if gone: discard c.resetStream(id)
      let empty = encodeContinuation(id, "", endHeaders = false).repeat(1000)
      var fed = 0
      while c.connError.len == 0 and fed < 200:
        discard c.feed(empty)
        inc fed
      check c.connError.len > 0

  test "a section over a limit should cost its own stream only, and leave HPACK in step (#620)":
    # The first field goes into the dynamic table, where a later response refers to it.
    proc block1(head, rest: string): string = head & "\x40\x01k\x01v" & rest
    proc literal(size: int): string =          # a field of about `size` octets
      result = "\x00\x01x\x7f"
      var left = size - 127
      while left >= 128:
        result.add char((left and 0x7f) or 0x80)
        left = left shr 7
      result.add char(left)
      result.add 'a'.repeat(size)
    proc send(id: uint32, fields: string): string =
      let step = 16000
      result = encodeHeaders(id, fields[0 ..< min(step, fields.len)], endStream = false,
                             endHeaders = fields.len <= step)
      for at in countup(step, fields.high, step):
        result.add encodeContinuation(id, fields[at ..< min(at + step, fields.len)],
                                      endHeaders = at + step >= fields.len)
    let table = "\x40\x01y\x7f\xa1\x1e" & 'b'.repeat(4000)   # an entry of 4 KB, index 62
    for (what, fields) in {"wire": literal(140_000), "many": literal(1000).repeat(200),
                           "bomb": table & "\xbe".repeat(100_000)}:
      for part in ["head", "interim", "trailers", "gone"]:
        checkpoint what & " " & part
        let c = newServerConn()
        let id = c.openStream()
        let other = c.openStream()
        var before = ""
        case part
        of "head": before = "\x88"                          # :status 200
        of "interim": before = "\x08\x03103"
        of "trailers": discard c.feed(encodeHeaders(id, "\x88", endStream = false, endHeaders = true))
        else: discard c.resetStream(id)
        let last = if what == "bomb": "\x40\x01k\x01v" else: ""   # it emptied the table
        let sent = c.feed(send(id, block1(before, fields & last)))
        check c.connError == ""
        if part != "gone":
          check c.streamFieldsTooLarge(id)
          check c.streamReset(id)
          check firstFrameOfType(sent, ftRstStream)
        discard c.feed(encodeHeaders(other, "\x88\xbe", endStream = true, endHeaders = true))
        check c.connError == ""
        check c.takeResponse(other).headers == @[("k", "v")]

  test "copies out of the dynamic table should be bounded in a section that is refused":
    # Two octets each: a field with a name of 4 KB from the table, which goes there again.
    let c = newServerConn()
    let id = c.openStream()
    var fields = "\x88\x40\x7f\xa1\x1e" & 'n'.repeat(4000) & "\x00"
    fields.add "\x7e\x00".repeat(8000)
    let t0 = cpuTime()
    var wire = encodeHeaders(id, fields[0 ..< 16000], endStream = false, endHeaders = false)
    wire.add encodeContinuation(id, fields[16000 .. ^1], endHeaders = true)
    discard c.feed(wire)
    check c.connError.len > 0
    check cpuTime() - t0 < 5

  test "the h2 client should RST a response body when it exceeds maxResponseBytes":
    let c = newServerConn(maxBody = 10)       # 10-byte cap
    let id = c.openStream()
    var server = encodeHeaders(id,
      (HpackEncoder()).encode(@[(":status", "200")]), endStream = false, endHeaders = true)
    server.add encodeData(id, repeat("x", 50), endStream = true)   # 50 > 10
    let toSend = c.feed(server)
    check c.streamReset(id)
    check c.streamTooLarge(id)
    check firstFrameOfType(toSend, ftRstStream)

  test "the h2 client should deliver a body normally when it is within maxResponseBytes":
    let c = newServerConn(maxBody = 100)
    let id = c.openStream()
    discard c.feed(serverResponse(id, "200", @[], "short body"))
    check c.streamDone(id)
    check not c.streamTooLarge(id)
    check c.takeResponse(id).body == "short body"

suite "h2 retry classification":
  test "the stream should be marked unprocessed when reset with REFUSED_STREAM (safe to retry)":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(encodeRstStream(id, errRefusedStream))
    check c.streamReset(id)
    check c.streamUnprocessed(id)

  test "the stream should not be marked unprocessed when reset with a non-refused RST_STREAM":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(encodeRstStream(id, errProtocolError))   # processed then failed
    check c.streamReset(id)
    check not c.streamUnprocessed(id)

  test "streams should be marked unprocessed when above GOAWAY's last-processed id":
    let c = newServerConn()
    let a = c.openStream()   # id 1
    let b = c.openStream()   # id 3
    let d = c.openStream()   # id 5
    discard c.feed(encodeFrame(ftGoAway, 0, 0, "\x00\x00\x00\x01\x00\x00\x00\x00"))
    check not c.streamUnprocessed(a)    # id 1 == last-processed: may have run
    check c.streamUnprocessed(b)        # id 3 > 1: not processed
    check c.streamUnprocessed(d)        # id 5 > 1: not processed

proc headForStream(id: uint32): string =
  encodeHeaders(id, (HpackEncoder()).encode(@[(":status", "200")]),
                endStream = false, endHeaders = true)

suite "h2 receive-side flow control":
  test "the receive window should advertise a larger initial window in SETTINGS":
    let c = newServerConn()
    var d: FrameDecoder
    d.feed(c.preamble()[connectionPreface.len .. ^1])
    var f: Frame
    check d.next(f)
    check f.typ == uint8(ftSettings)
    var initWin = 0'u32
    for (id, v) in parseSettings(f.payload):
      if id == settingsInitialWindowSize: initWin = v
    check initWin > 65535'u32                    # bigger than the 64 KiB default

  test "the receive window should batch WINDOW_UPDATEs when the body is small":
    let c = newServerConn()
    let id = c.openStream()
    var server = headForStream(id)
    server.add encodeData(id, repeat("x", 1000), endStream = false)   # well under threshold
    let toSend = c.feed(server)
    check not firstFrameOfType(toSend, ftWindowUpdate)

  test "the receive window should replenish with a WINDOW_UPDATE when consumed crosses the threshold":
    let c = newServerConn()
    let id = c.openStream()
    var server = headForStream(id)
    for _ in 0 ..< 270:                          # 270 x 16000 = 4.32 MB > 4 MiB
      server.add encodeData(id, repeat("x", 16000), endStream = false)
    let toSend = c.feed(server)
    check firstFrameOfType(toSend, ftWindowUpdate)

  test "the windows can be configured, and are what is granted and enforced":
    proc preface(c: H2Conn): tuple[stream, conn: int] =
      result.conn = 65535
      var d: FrameDecoder
      d.feed(c.preamble()[connectionPreface.len .. ^1])
      var f: Frame
      while d.next(f):
        if f.typ == uint8(ftSettings):
          for (id, v) in parseSettings(f.payload):
            if id == settingsInitialWindowSize: result.stream = v.int
        elif f.typ == uint8(ftWindowUpdate):
          check f.payload != "\0\0\0\0"             # an increment of 0 is an error
          result.conn += readU32(f.payload, 0).int
    check initH2Conn().preface == (8 * 1024 * 1024, 0x3fff_ffff)
    check initH2Conn(0, 16_384, 65_535).preface == (16_384, 65_535)
    check initH2Conn(0, 0x7fff_ffff, 0x7fff_ffff).preface == (0x7fff_ffff, 0x7fff_ffff)

    let c = initH2Conn(0, streamWindow = 40_000)
    discard c.feed(encodeSettings([]))
    let id = c.openStream()
    c.setSinkMode(id)
    let within = c.feed(headForStream(id) & encodeData(id, repeat("x", 16_000), false) &
                        encodeData(id, repeat("x", 16_000), false))
    check not firstFrameOfType(within, ftRstStream)
    check not firstFrameOfType(within, ftWindowUpdate)
    check firstFrameOfType(c.ackRecv(id, 20_000), ftWindowUpdate)   # half of it is read
    let beyond = c.feed(encodeData(id, repeat("x", 16_000), false) &
                        encodeData(id, repeat("x", 13_000), false))
    check firstFrameOfType(beyond, ftRstStream)          # 61000 sent, 60000 granted

proc dataBytes(s: string): int =
  ## Total DATA-frame payload bytes in a serialized frame sequence.
  var d: FrameDecoder
  d.feed(s)
  var f: Frame
  while d.next(f):
    if f.typ == uint8(ftData): result += f.payload.len

suite "h2 send-side flow control":
  test "the send window should cap the initial body to the window and release the rest on WINDOW_UPDATE":
    let c = newServerConn()
    let sid = c.openStream()
    let body = repeat("x", 200_000)          # > the 65535 default send window
    let head = @[(":method", "POST"), (":scheme", "https"),
                 (":path", "/"), (":authority", "x")]
    let out1 = c.encodeRequest(sid, head, body)
    check dataBytes(out1) == 65535           # only the initial window goes out now

    # grant 100k on the stream and the connection
    let out2 = c.feed(encodeWindowUpdate(sid, 100_000) & encodeWindowUpdate(0, 100_000))
    check dataBytes(out2) == 100_000

    # grant the rest; the whole body must be sent, and no more
    let out3 = c.feed(encodeWindowUpdate(sid, 200_000) & encodeWindowUpdate(0, 200_000))
    check dataBytes(out1) + dataBytes(out2) + dataBytes(out3) == 200_000

suite "h2 early response closes the send side (RFC 9113 8.1)":
  # A server may answer completely before consuming the whole request body (413, auth
  # reject, an /echo that errors early). Once the complete response is in, the client
  # aborts the remaining body with RST_STREAM(CANCEL) -- like Go net/http -- instead
  # of pushing windowed-out DATA at a peer that no longer wants it. Beyond the 8.1
  # SHOULD, late DATA is actively harmful against hypercorn/python-h2: DATA on a
  # stream the server considers closed is dropped WITHOUT crediting its inbound
  # connection window (h2 issue #1210), so each late frame permanently shrinks it
  # and a long-lived mux slowly wedges. The same applies after a server RST_STREAM:
  # further DATA there is DATA on a closed stream (RFC 9113 5.1).
  let post = @[(":method", "POST"), (":scheme", "https"),
               (":path", "/"), (":authority", "x")]

  test "a complete response with body still queued cancels the stream and stops the DATA":
    let c = newServerConn()
    let sid = c.openStream()
    let out1 = c.encodeRequest(sid, post, repeat("x", 200_000))  # > 65535 send window
    check dataBytes(out1) == 65535               # tail is windowed out, still queued
    # The server answers completely (headers + END_STREAM) without draining the body.
    let resp = c.feed(encodeHeaders(sid, (HpackEncoder()).encode(@[(":status", "200")]),
                                    endStream = true, endHeaders = true))
    check firstFrameOfType(resp, ftRstStream)    # client aborts the rest (8.1, CANCEL)
    check dataBytes(resp) == 0
    # A window grant afterwards must NOT release the dead stream's queued tail.
    let out2 = c.feed(encodeWindowUpdate(sid, 200_000) & encodeWindowUpdate(0, 200_000))
    check dataBytes(out2) == 0
    # The complete response is kept (a client MUST NOT discard it, 8.1).
    check c.streamDone(sid)
    check c.takeResponse(sid).status == 200

  test "a server RST with body still queued stops the DATA without an RST echo":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, post, repeat("x", 200_000))     # 65535 out, tail queued
    let resp = c.feed(encodeRstStream(sid, errCancel))           # server kills the stream
    check not firstFrameOfType(resp, ftRstStream)  # no RST at an already-closed stream
    let out2 = c.feed(encodeWindowUpdate(sid, 200_000) & encodeWindowUpdate(0, 200_000))
    check dataBytes(out2) == 0                   # no DATA on a closed stream (5.1)

  test "a complete response to a bodiless request does not get a spurious RST":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"),
                                   (":path", "/"), (":authority", "x")], "")
    let resp = c.feed(encodeHeaders(sid, (HpackEncoder()).encode(@[(":status", "200")]),
                                    endStream = true, endHeaders = true))
    check not firstFrameOfType(resp, ftRstStream)  # END_STREAM rode the HEADERS: closed
    check c.streamDone(sid)
    check c.takeResponse(sid).status == 200

suite "h2 max concurrent streams":
  test "the h2 client should read the peer's MAX_CONCURRENT_STREAMS from SETTINGS":
    let c = newServerConn()
    check c.maxConcurrentStreams == int.high        # unlimited until advertised
    discard c.feed(encodeSettings({settingsMaxConcurrentStreams: 3'u32}))
    check c.maxConcurrentStreams == 3

suite "h2 SETTINGS_HEADER_TABLE_SIZE":
  proc blockStart(c: H2Conn): uint8 =
    let sid = c.openStream()
    var d: FrameDecoder
    d.feed(c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"), (":path", "/"),
                                  (":authority", "x")], body = ""))
    var f: Frame
    check d.next(f)
    var dec = initHpackDecoder()
    check dec.decode(f.payload).len == 4
    uint8(f.payload[0])
  const update = 0x20'u8                                    # to a size of 0

  test "a lower limit should be answered once, by the next header block (#527)":
    let c = newServerConn()
    check c.blockStart != update
    discard c.feed(encodeSettings([(settingsHeaderTableSize, 0'u32)]))
    check c.blockStart == update
    check c.blockStart != update

  test "a limit that was lowered and raised again should be answered too":
    let c = newServerConn()
    discard c.feed(encodeSettings([(settingsHeaderTableSize, 100'u32),
                                   (settingsHeaderTableSize, 4096'u32)]))
    check c.blockStart == update

  test "a limit that is not lower should not be answered":
    let c = newServerConn()
    discard c.feed(encodeSettings([(settingsHeaderTableSize, 65536'u32)]))
    check c.blockStart != update

suite "h2 CONTINUATION on send":
  test "the h2 client should split a large header block across HEADERS and CONTINUATION frames":
    let c = newServerConn()
    let sid = c.openStream()
    let big = repeat("v", 20_000)          # forces the block over the 16384 frame size
    let want = @[(":method", "GET"), (":scheme", "https"), (":path", "/"),
                 (":authority", "x"), ("x-big", big)]
    let wire = c.encodeRequest(sid, want, body = "")

    var d: FrameDecoder
    d.feed(wire)
    var frames: seq[Frame]
    var f: Frame
    while d.next(f): frames.add f

    check frames.len >= 2
    check frames[0].typ == uint8(ftHeaders)
    check (frames[0].flags and flagEndHeaders) == 0        # more headers follow
    check frames[^1].typ == uint8(ftContinuation)
    check (frames[^1].flags and flagEndHeaders) != 0       # last one ends the block
    for fr in frames:
      check fr.payload.len <= defaultMaxFrameSize          # every frame within the limit

    var hb = ""
    for fr in frames: hb.add fr.payload
    var dec = initHpackDecoder()
    check dec.decode(hb) == want                           # reassembles losslessly

suite "h2 connection errors":
  test "the h2 client should reject a server when its first frame is not SETTINGS (GOAWAY)":
    let c = initH2Conn()                       # deliberately NOT pre-fed a preface
    let toSend = c.feed(encodePing("01234567"))  # first frame is PING, not SETTINGS
    check c.connError.len > 0
    check not c.canReuse()
    check firstFrameOfType(toSend, ftGoAway)

  test "the h2 client should reject a frame when it is larger than the max frame size (GOAWAY)":
    let c = newServerConn()
    let oversized = encodeFrame(ftData, 0, 1'u32, repeat("x", 20_000))  # > 16384
    let toSend = c.feed(oversized)
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "the h2 client should reject an unexpected PUSH_PROMISE when push is disabled (GOAWAY)":
    let c = newServerConn()
    let toSend = c.feed(encodeFrame(ftPushPromise, 0, 1'u32, "\x00\x00\x00\x02hdr"))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

proc paddedData(id: uint32, data: string, padLen: int, endStream: bool): string =
  ## A DATA frame with `padLen` bytes of padding: [pad length][data][zero padding].
  let flags = flagPadded or (if endStream: flagEndStream else: 0'u8)
  encodeFrame(ftData, flags, id, char(padLen) & data & repeat('\0', padLen))

suite "h2 frame padding":
  test "the h2 client should strip DATA frame padding from the body":
    let c = newServerConn()
    let id = c.openStream()
    var server = headForStream(id)
    server.add paddedData(id, "hello", padLen = 7, endStream = true)
    discard c.feed(server)
    check c.streamDone(id)
    check c.takeResponse(id).body == "hello"     # pad byte + 7 padding bytes gone

  test "the h2 client should strip HEADERS frame padding before HPACK decode":
    let c = newServerConn()
    let id = c.openStream()
    let block0 = (HpackEncoder()).encode(@[(":status", "200"), ("x-k", "v")])
    let payload = char(4) & block0 & repeat('\0', 4)
    var server = encodeFrame(ftHeaders, flagPadded or flagEndHeaders, id, payload)
    server.add encodeData(id, "body", endStream = true)
    discard c.feed(server)
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200
    check resp.headers == @[("x-k", "v")]        # padding did not corrupt HPACK
    check resp.body == "body"

  test "a zero-data padded DATA frame should be delivered as empty":
    let c = newServerConn()
    let id = c.openStream()
    var server = headForStream(id)
    server.add paddedData(id, "", padLen = 5, endStream = true)
    discard c.feed(server)
    check c.streamDone(id)
    check c.takeResponse(id).body == ""

  test "the h2 client should reject DATA padding that meets or exceeds the payload (PROTOCOL_ERROR)":
    let c = newServerConn()
    let id = c.openStream()
    var server = headForStream(id)
    # Pad length 10, but only 5 bytes follow the pad-length byte.
    server.add encodeFrame(ftData, flagPadded or flagEndStream, id, char(10) & "short")
    let toSend = c.feed(server)
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

proc goAwayCode(s: string): uint32 =
  ## The error code carried by the first GOAWAY frame in `s`.
  var d: FrameDecoder
  d.feed(s)
  var f: Frame
  while d.next(f):
    if f.typ == uint8(ftGoAway) and f.payload.len >= 8: return readU32(f.payload, 4)
  high(uint32)                                 # no GOAWAY: never a real error code

proc priorityBlock(): string =
  ## The 5-octet priority block of a HEADERS frame (RFC 9113 6.2): a 31-bit stream
  ## dependency (plus the exclusive bit) and a weight.
  "\x80\x00\x00\x01" & "\x10"

suite "h2 header block framing":
  test "a HEADERS frame with a priority block decodes the header block after it":
    let c = newServerConn()
    let id = c.openStream()
    let block0 = (HpackEncoder()).encode(@[(":status", "200"), ("x-k", "v")])
    var server = encodeFrame(ftHeaders, flagPriority or flagEndHeaders, id,
                             priorityBlock() & block0)
    server.add encodeData(id, "body", endStream = true)
    discard c.feed(server)
    check c.connError.len == 0
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200
    check resp.headers == @[("x-k", "v")]      # the priority block did not reach HPACK
    check resp.body == "body"

  test "a HEADERS frame that is both padded and prioritized strips both":
    let c = newServerConn()
    let id = c.openStream()
    let block0 = (HpackEncoder()).encode(@[(":status", "200"), ("x-k", "v")])
    let payload = char(6) & priorityBlock() & block0 & repeat('\0', 6)
    var server = encodeFrame(ftHeaders, flagPadded or flagPriority or flagEndHeaders,
                             id, payload)
    server.add encodeData(id, "body", endStream = true)
    discard c.feed(server)
    check c.connError.len == 0
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200
    check resp.headers == @[("x-k", "v")]
    check resp.body == "body"

  test "a header block split across CONTINUATION frames decodes as one block":
    let c = newServerConn()
    let id = c.openStream()
    let long = repeat("v", 4000)
    let block0 = (HpackEncoder()).encode(@[
      (":status", "200"), ("x-long", long), ("x-b", "2")])
    check block0.len > 60                      # the split points below must be interior
    # Cut the block at two offsets that fall inside a literal, so the fragments are
    # only valid once reassembled, and hand each frame to its own `feed` so the
    # decoder buffer is compacted between them.
    let a = 7
    let b = block0.len - 9
    var toSend = c.feed(encodeFrame(ftHeaders, flagPadded, id,
      char(3) & block0[0 ..< a] & repeat('\0', 3)))   # padded, no END_HEADERS
    toSend.add c.feed(encodeContinuation(id, block0[a ..< b], endHeaders = false))
    toSend.add c.feed(encodeContinuation(id, block0[b ..< block0.len], endHeaders = true))
    toSend.add c.feed(encodeData(id, "body", endStream = true))
    check c.connError.len == 0
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200
    check resp.headers == @[("x-long", long), ("x-b", "2")]
    check resp.body == "body"

  test "a padded HEADERS frame whose content is all padding contributes nothing":
    let c = newServerConn()
    let id = c.openStream()
    let block0 = (HpackEncoder()).encode(@[(":status", "200"), ("x-k", "v")])
    # Pad length 4 with exactly 4 bytes after the pad-length octet: a legal frame
    # with a zero-length fragment. The block then arrives on the CONTINUATION.
    var toSend = c.feed(encodeFrame(ftHeaders, flagPadded, id,
                                    char(4) & repeat('\0', 4)))
    toSend.add c.feed(encodeContinuation(id, block0, endHeaders = true))
    toSend.add c.feed(encodeData(id, "body", endStream = true))
    check c.connError.len == 0
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200
    check resp.headers == @[("x-k", "v")]

  test "HEADERS padding that exceeds the payload is a PROTOCOL_ERROR":
    let c = newServerConn()
    let id = c.openStream()
    # Pad length 10, but only 5 bytes follow the pad-length byte.
    let toSend = c.feed(encodeFrame(ftHeaders, flagPadded or flagEndHeaders, id,
                                    char(10) & "short"))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)
    check goAwayCode(toSend) == errProtocolError

  test "a padded HEADERS frame with no pad-length octet is a FRAME_SIZE_ERROR":
    let c = newServerConn()
    let id = c.openStream()
    let toSend = c.feed(encodeFrame(ftHeaders, flagPadded or flagEndHeaders, id, ""))
    check c.connError.len > 0
    check goAwayCode(toSend) == errFrameSizeError

  test "a HEADERS frame with a truncated priority block is a FRAME_SIZE_ERROR":
    let c = newServerConn()
    let id = c.openStream()
    let toSend = c.feed(encodeFrame(ftHeaders, flagPriority or flagEndHeaders, id,
                                    "\x00\x00\x00\x01"))   # 4 octets, 5 required
    check c.connError.len > 0
    check goAwayCode(toSend) == errFrameSizeError

  test "a Huffman-coded response header round trips through the connection":
    let c = newServerConn()
    let id = c.openStream()
    # The encoder Huffman-codes a literal when that is shorter on the wire, so this
    # value reaches the decoder as a coded literal inside the header block.
    let value = "https://cdn.example.com/a/very/compressible/path?q=aaaaaaaa"
    let block0 = (HpackEncoder()).encode(@[(":status", "200"), ("location", value)])
    check block0.len < (":status200location" & value).len   # it really was coded
    var server = encodeFrame(ftHeaders, flagEndHeaders, id, block0)
    server.add encodeData(id, "body", endStream = true)
    discard c.feed(server)
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.headers == @[("location", value)]

proc hasConnWindowUpdate(s: string): bool =
  ## True if `s` contains a connection-level (stream 0) WINDOW_UPDATE.
  var d: FrameDecoder
  d.feed(s)
  var f: Frame
  while d.next(f):
    if f.typ == uint8(ftWindowUpdate) and f.streamId == 0'u32: return true

suite "h2 interim responses and trailers":
  test "the h2 client should ignore a 1xx interim HEADERS block before the final response":
    let c = newServerConn()
    let id = c.openStream()
    let enc = HpackEncoder()                       # one server-side HPACK stream
    var server = encodeHeaders(id,
      enc.encode(@[(":status", "103"), ("link", "</s.css>; rel=preload")]),
      endStream = false, endHeaders = true)
    server.add encodeHeaders(id,
      enc.encode(@[(":status", "200"), ("content-type", "text/html")]),
      endStream = false, endHeaders = true)
    server.add encodeData(id, "body", endStream = true)
    discard c.feed(server)
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200                        # final status, not 103
    check resp.headers == @[("content-type", "text/html")]  # 103 "link" did not leak
    check resp.body == "body"

  test "the h2 client should not surface trailers as response headers":
    let c = newServerConn()
    let id = c.openStream()
    let enc = HpackEncoder()
    var server = encodeHeaders(id,
      enc.encode(@[(":status", "200"), ("content-type", "text/plain")]),
      endStream = false, endHeaders = true)
    server.add encodeData(id, "hello", endStream = false)
    server.add encodeHeaders(id, enc.encode(@[("grpc-status", "0")]),
                             endStream = true, endHeaders = true)   # trailers
    discard c.feed(server)
    check c.streamDone(id)
    let resp = c.takeResponse(id)
    check resp.status == 200
    check resp.body == "hello"
    check resp.headers == @[("content-type", "text/plain")]  # grpc-status trailer dropped

suite "h2 flow control on reset streams":
  test "content that a response cannot have should count toward the connection window (#529)":
    for isHead in [false, true]:
      for ends in [false, true]:
        checkpoint "HEAD: " & $isHead & ", END_STREAM: " & $ends
        let c = newServerConn()
        var got = ""
        for _ in 0 ..< 270:                 # 4.32 MB, more than the client holds back
          let id = c.openStream()
          discard c.encodeRequest(id, @[(":method", if isHead: "HEAD" else: "GET"),
            (":scheme", "https"), (":path", "/"), (":authority", "x")], body = "")
          let answer = encodeHeaders(id, (HpackEncoder()).encode(
            @[(":status", if isHead: "200" else: "204")]), endStream = false, endHeaders = true)
          let sent = c.feed(answer & encodeData(id, repeat("x", 16000), endStream = ends))
          check firstFrameOfType(sent, ftRstStream) == not ends     # it takes no more of it
          check c.streamDone(id)
          check c.takeResponse(id).body == ""
          got.add sent
        check hasConnWindowUpdate(got)

  test "the connection window should count DATA on a reset stream toward the connection window":
    # A tiny body cap makes the first DATA reset the stream; the server then keeps
    # sending DATA in-flight on that stream. It must still replenish the connection
    # flow-control window (RFC 9113 6.9.1), or a pooled connection slowly stalls.
    let c = newServerConn(maxBody = 10)
    let id = c.openStream()
    var server = headForStream(id)
    server.add encodeData(id, repeat("x", 50), endStream = false)   # 50 > 10 -> RST
    discard c.feed(server)
    check c.streamReset(id)
    var more = ""
    for _ in 0 ..< 270: more.add encodeData(id, repeat("x", 16000), endStream = false)
    let toSend = c.feed(more)                       # 270 x 16000 = 4.32 MB > connReplenish
    check hasConnWindowUpdate(toSend)               # connection window given back

  test "the connection window should count DATA that overruns the STREAM window (no leak)":
    # A frame that overruns the per-stream receive window RSTs the stream
    # (FLOW_CONTROL_ERROR), but its payload was already debited from the CONNECTION
    # window (RFC 9113 6.9.1). That debit must be credited back, or every stream
    # overrun leaks its overrunning frame's bytes from the connection window and a
    # long-lived mux slowly stalls at conn-window 0 (the h2 soak signature).
    #
    # A stream is put in sinkMode so its window is HELD (no eager stream WINDOW_UPDATE);
    # an eager stream would replenish its window as DATA arrives and never overrun.
    # Drive its receive window to exactly 0 with a DATA total that is an exact multiple
    # of connReplenish (so the batched connection-pending counter lands back at 0, no
    # pending residual), then send one more DATA frame -- the overrun. Post-fix its
    # 16384 bytes are credited to the connection pending; a fresh (eager) stream then
    # only needs connReplenish-16384 more bytes to trip the connection WINDOW_UPDATE
    # threshold. Pre-fix (the leak) the overrun bytes vanish, so that same feed stays
    # 16384 short of the threshold and emits nothing.
    const frameSz = 16384                             # defaultMaxFrameSize
    const streamWin = 8 * 1024 * 1024                 # recvWindowSize we advertise
    const connReplenish = 4 * 1024 * 1024
    let c = newServerConn()
    let a = c.openStream()
    c.setSinkMode(a)                                  # hold the stream window so it can overrun
    var srv = headForStream(a)
    for _ in 0 ..< (streamWin div frameSz):           # 512 frames = 8 MiB = exactly streamWin
      srv.add encodeData(a, repeat("x", frameSz), endStream = false)  # recvWindow -> exactly 0
    discard c.feed(srv)                               # connPending back to 0 (8 MiB is 2x conn)
    check not c.streamReset(a)                        # window at 0, not yet overrun
    let overrun = c.feed(encodeData(a, repeat("x", frameSz), endStream = false))
    check c.streamReset(a)                            # this frame overran the stream window
    check not hasConnWindowUpdate(overrun)            # 16384 < connReplenish: no flush yet
    # A fresh eager stream carries connReplenish-frameSz more bytes. WITH the overrun
    # credited (fix) this reaches the threshold and emits a connection WINDOW_UPDATE;
    # WITHOUT it (leak) it stops one frame short and emits nothing.
    let b = c.openStream()
    var srv2 = headForStream(b)
    for _ in 0 ..< (connReplenish div frameSz - 1):   # connReplenish - frameSz, in whole frames
      srv2.add encodeData(b, repeat("y", frameSz), endStream = false)
    let toSend2 = c.feed(srv2)
    check hasConnWindowUpdate(toSend2)                # fails pre-fix: the overrun leaked

  test "the connection window credits should exactly match debits across mixed drop paths":
    # End-to-end accounting: over exchanges that hit the stray-after-END, reset-stream,
    # and stream-overrun DROP paths, the connection WINDOW_UPDATE credits the client
    # emits must sum to EXACTLY the DATA bytes it debited. A per-path leak shows up as
    # credited < debited. The plan lands the WITH-fix total on an exact connReplenish
    # boundary so no credit is stranded below the batch threshold and the comparison is
    # exact; the leaked overrun frame (pre-fix) then leaves the final batch one frame
    # short of the boundary, so it never flushes and credited falls a whole connReplenish
    # behind. NO body cap here: a cap would RST the sink stream on its first DATA frame
    # (the capped path, which credits and is covered above) before it could ever overrun.
    const frameSz = 16384
    const connReplenish = 4 * 1024 * 1024
    let c = newServerConn()
    var debited = 0
    var allOut = ""                                   # every connection WINDOW_UPDATE ends up here
    # 1) stray DATA after END_STREAM (drop-after-END path): open, end cleanly, then DATA.
    block:
      let id = c.openStream()
      allOut.add c.feed(headForStream(id) & encodeData(id, "", endStream = true))  # ends stream
      allOut.add c.feed(encodeData(id, repeat("x", frameSz), endStream = false))   # stray -> dropped
      debited += frameSz
    # 2) reset-stream path: the server RSTs a live stream, then keeps sending DATA on it.
    block:
      let id = c.openStream()
      allOut.add c.feed(headForStream(id) & encodeRstStream(id, errCancel))        # server reset
      allOut.add c.feed(encodeData(id, repeat("x", frameSz), endStream = false))   # reset-stream path
      debited += frameSz
    # 3) stream-overrun path: a sinkMode stream (window held, so it CAN overrun; an eager
    #    stream replenishes as DATA arrives and never does) driven to window 0, then one
    #    overrun frame. The 8 MiB fill flushes through the batcher and leaves the pending
    #    counter back where the two blocks above left it (2*frameSz), so the overrun
    #    frame's OWN credit is isolated as what tips the final batch below.
    let ov = c.openStream()
    c.setSinkMode(ov)
    var srv = headForStream(ov)
    for _ in 0 ..< (8 * 1024 * 1024 div frameSz):     # exactly the 8 MiB stream window
      srv.add encodeData(ov, repeat("x", frameSz), endStream = false)
      debited += frameSz
    allOut.add c.feed(srv)
    check not c.streamReset(ov)                       # window at exactly 0, not yet overrun
    allOut.add c.feed(encodeData(ov, repeat("x", frameSz), endStream = false))     # overrun -> RST
    debited += frameSz
    check c.streamReset(ov)                           # the overrun path was actually taken
    # Feed exactly enough DATA on the now-reset ov stream (the crediting reset path) to
    # land the WITH-fix debit total on a connReplenish boundary: with the fix the final
    # batch flushes and credited == debited; without it the batch stays frameSz short
    # and never flushes.
    let fill = (connReplenish - (debited mod connReplenish)) mod connReplenish
    var fillLeft = fill
    while fillLeft > 0:
      let n = min(frameSz, fillLeft)
      allOut.add c.feed(encodeData(ov, repeat("x", n), endStream = false))
      debited += n; fillLeft -= n
    check debited mod connReplenish == 0              # the WITH-fix plan lands on a boundary
    # Sum every connection WINDOW_UPDATE the client emitted across the whole exchange.
    var credited = 0
    var d: FrameDecoder
    d.feed(allOut)
    var f: Frame
    while d.next(f):
      if f.typ == uint8(ftWindowUpdate) and f.streamId == 0'u32:
        credited += int(readU32(f.payload, 0) and 0x7fffffff'u32)
    check credited == debited                         # no leak on any drop path

proc allFrames(s: string): seq[Frame] =
  var d: FrameDecoder
  d.feed(s)
  var f: Frame
  while d.next(f): result.add f

proc endStreamCount(s: string): int =
  for f in allFrames(s):
    if (f.flags and flagEndStream) != 0: inc result

proc lastFrameEndsStream(s: string): bool =
  let fs = allFrames(s)
  fs.len > 0 and (fs[^1].flags and flagEndStream) != 0

suite "h2 streaming request body":
  # Pull-based upload: HEADERS without END_STREAM, then DATA frames from the
  # producer, END_STREAM on the final frame. Exercises the sans-io send API
  # (encodeRequestHead / queueSend / finishSend) the engine drives.
  let head = @[(":method", "POST"), (":scheme", "https"),
               (":path", "/"), (":authority", "x")]

  test "a streamed body should send HEADERS without END_STREAM, DATA per chunk, END_STREAM last":
    let c = newServerConn()
    let sid = c.openStream()
    var wire = c.encodeRequestHead(sid, head)
    let hs = allFrames(wire)
    check hs.len == 1 and hs[0].typ == uint8(ftHeaders)
    check (hs[0].flags and flagEndStream) == 0     # body follows, so not ended here
    wire.add c.queueSend(sid, "hello ")
    wire.add c.queueSend(sid, "world")
    wire.add c.finishSend(sid)
    check dataBytes(wire) == len("hello world")     # whole body on the wire
    check endStreamCount(wire) == 1                  # END_STREAM exactly once...
    check lastFrameEndsStream(wire)                  # ...on the final frame

  test "an empty streamed body should end the stream with an empty DATA frame":
    let c = newServerConn()
    let sid = c.openStream()
    var wire = c.encodeRequestHead(sid, head)
    wire.add c.finishSend(sid)                       # no chunks produced
    let fs = allFrames(wire)
    check fs.len == 2
    check fs[0].typ == uint8(ftHeaders) and (fs[0].flags and flagEndStream) == 0
    check fs[1].typ == uint8(ftData) and fs[1].payload.len == 0
    check (fs[1].flags and flagEndStream) != 0

  test "a streamed chunk over the window should be released by WINDOW_UPDATE with END_STREAM on the tail":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequestHead(sid, head)
    let out1 = c.queueSend(sid, repeat("x", 100_000))  # > 65535 default send window
    check dataBytes(out1) == 65535                   # only the window goes out now
    check not c.sendDrained(sid)                     # tail still queued
    let out2 = c.finishSend(sid)                     # windowed out: nothing to emit yet
    check dataBytes(out2) == 0
    let out3 = c.feed(encodeWindowUpdate(sid, 100_000) & encodeWindowUpdate(0, 100_000))
    check dataBytes(out1) + dataBytes(out3) == 100_000  # the whole body, no more
    check c.sendDrained(sid)
    check lastFrameEndsStream(out3)                  # END_STREAM rides the tail

suite "h2 streamed upload framing":
  # `queueSend` frames each streamed chunk itself. The bytes it puts on the wire
  # must stay identical to what a staging buffer would have produced, whatever the
  # send window and the peer's max frame size do to the split.
  let head = @[(":method", "POST"), (":scheme", "https"),
               (":path", "/"), (":authority", "x")]

  proc dataFrames(sid: uint32, payload: string, mfs = defaultMaxFrameSize,
                  endStream = false): string =
    ## The DATA frames a conforming sender emits for `payload`: split at the peer's
    ## max frame size, END_STREAM on the last one when asked. Built independently of
    ## the connection's own framing path, so comparing against it is a real check.
    if payload.len == 0:
      return encodeData(sid, "", endStream = endStream)
    var off = 0
    while off < payload.len:
      let n = min(mfs, payload.len - off)
      off += n
      result.add encodeData(sid, payload[off - n ..< off],
                            endStream = endStream and off >= payload.len)

  test "many streamed chunks under an open window should frame every chunk verbatim":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequestHead(sid, head)
    var wire, expected = ""
    for i in 0 ..< 32:                               # 32 KiB total: fits the window
      let chunk = repeat(chr(ord('a') + (i mod 26)), 1000)
      wire.add c.queueSend(sid, chunk)
      expected.add dataFrames(sid, chunk)
      check c.sendDrained(sid)                       # window open: nothing parked
    wire.add c.finishSend(sid)
    expected.add encodeData(sid, "", endStream = true)
    check wire == expected

  test "a window-blocked remainder should stay ordered and framed across a WINDOW_UPDATE":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequestHead(sid, head)
    let first = repeat("a", 70_000)                  # > the 65535 default send window
    let out1 = c.queueSend(sid, first)
    check out1 == dataFrames(sid, first[0 ..< 65535])
    check not c.sendDrained(sid)                     # the tail is parked
    let out2 = c.queueSend(sid, repeat("b", 2_000))  # queued behind the block
    check out2 == ""
    check c.finishSend(sid) == ""                    # windowed out: nothing to emit
    let rest = first[65535 .. ^1] & repeat("b", 2_000)
    let out3 = c.feed(encodeWindowUpdate(sid, 1_000_000) &
                      encodeWindowUpdate(0, 1_000_000))
    check out3 == dataFrames(sid, rest, endStream = true)
    check c.sendDrained(sid)
    check endStreamCount(out1 & out3) == 1

  test "a chunk over the peer max frame size should split into max-size DATA frames":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequestHead(sid, head)
    let chunk = repeat("z", 40_000)                  # fits the window, not one frame
    let wire = c.queueSend(sid, chunk)
    check wire == dataFrames(sid, chunk)             # 16384 + 16384 + 7232
    check allFrames(wire).len == 3
    check c.sendDrained(sid)

  test "a peer-announced max frame size should split streamed chunks at that size":
    let c = initH2Conn()
    discard c.feed(encodeSettings([(settingsMaxFrameSize, 20_000'u32)]))
    let sid = c.openStream()
    discard c.encodeRequestHead(sid, head)
    let chunk = repeat("m", 45_000)                  # fits the window, not one frame
    check c.queueSend(sid, chunk) == dataFrames(sid, chunk, mfs = 20_000)

  test "a chunk that outruns the window should send the window now and the rest on credit":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequestHead(sid, head)
    let chunk = repeat("w", 200_000)                 # 3x the 65535 default window
    let out1 = c.queueSend(sid, chunk)
    check out1 == dataFrames(sid, chunk[0 ..< 65535])
    check not c.sendDrained(sid)
    let out2 = c.feed(encodeWindowUpdate(sid, 50_000) & encodeWindowUpdate(0, 50_000))
    check out2 == dataFrames(sid, chunk[65535 ..< 115_535])
    check c.finishSend(sid) == ""                    # still windowed out
    let out3 = c.feed(encodeWindowUpdate(sid, 200_000) & encodeWindowUpdate(0, 200_000))
    check out3 == dataFrames(sid, chunk[115_535 .. ^1], endStream = true)
    check c.sendDrained(sid)
    check endStreamCount(out1 & out2 & out3) == 1    # END_STREAM on the final frame only

  test "a final chunk that fits should carry END_STREAM on its own last DATA frame":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequestHead(sid, head)
    # Park the body behind an exhausted window, close it, then release: END_STREAM
    # has to ride the last DATA frame of the tail, not a separate empty frame.
    let body = repeat("f", 70_000)
    let out1 = c.queueSend(sid, body)
    discard c.finishSend(sid)
    let out2 = c.feed(encodeWindowUpdate(sid, 100_000) & encodeWindowUpdate(0, 100_000))
    check out2 == dataFrames(sid, body[65535 .. ^1], endStream = true)
    check dataBytes(out1 & out2) == body.len         # no empty trailing DATA frame
    check lastFrameEndsStream(out2)

  test "a streamed body with trailers should end on the trailing HEADERS, not on DATA":
    let c = newServerConn()
    let sid = c.openStream()
    var wire = c.encodeRequestHead(sid, head)
    let body = repeat("t", 20_000)
    wire.add c.queueSend(sid, body)
    wire.add c.finishSend(sid, @[("x-checksum", "abc")])
    let fs = allFrames(wire)
    check fs.len >= 3
    check fs[0].typ == uint8(ftHeaders)
    var sent = ""
    for f in fs[1 ..< fs.len - 1]:
      check f.typ == uint8(ftData)
      check (f.flags and flagEndStream) == 0         # END_STREAM belongs to the trailers
      sent.add f.payload
    check sent == body
    check fs[^1].typ == uint8(ftHeaders)
    check (fs[^1].flags and flagEndStream) != 0
    check endStreamCount(wire) == 1

  test "trailers should follow a window-blocked tail once the window reopens":
    let c = newServerConn()
    let sid = c.openStream()
    let sid2 = c.openStream()                        # a second stream must not confuse it
    discard c.encodeRequestHead(sid, head)
    let body = repeat("u", 70_000)
    let out1 = c.queueSend(sid, body)
    check dataBytes(out1) == 65535
    discard c.finishSend(sid, @[("x-checksum", "def")])
    let out2 = c.feed(encodeWindowUpdate(sid, 100_000) & encodeWindowUpdate(0, 100_000))
    let fs = allFrames(out2)
    check fs[0].typ == uint8(ftData)
    check (fs[0].flags and flagEndStream) == 0
    check fs[0].payload == body[65535 .. ^1]
    check fs[^1].typ == uint8(ftHeaders)
    check fs[^1].streamId == sid
    check (fs[^1].flags and flagEndStream) != 0
    check endStreamCount(out1 & out2) == 1
    check c.sendDrained(sid2)                        # untouched by the flush

suite "h2 staged request bodies":
  # The async mux frames request DATA right before it writes it, and nowhere else: what is
  # framed earlier could be overtaken, or be left out after it has been counted.
  let head = @[(":method", "POST"), (":scheme", "https"),
               (":path", "/"), (":authority", "x")]

  proc opened(c: H2Conn, body: string): uint32 =
    result = c.openStream()
    discard c.encodeRequestHead(result, head)
    c.stage(result, body)

  proc released(c: H2Conn, limit = high(int)): seq[(uint32, string)] =
    var wire = ""
    c.release(wire, limit)
    for f in allFrames(wire): result.add (f.streamId, f.payload)

  test "receiving a WINDOW_UPDATE frames nothing":
    let c = newServerConn()
    let sid = c.opened(repeat("a", 65_535) & "tail")
    check c.released().len == 4                      # the window, in frames of 16 KiB
    check not c.sendable
    let answer = c.receive(encodeWindowUpdate(sid, 100) & encodeWindowUpdate(0, 100) &
                           encodePing("12345678"))
    check answer == encodePing("12345678", ack = true)
    check c.touchedStreams == @[sid]
    check c.sendable
    check c.released() == @[(sid, "tail")]

  test "a SETTINGS that widens the windows frames nothing either":
    let c = newServerConn()
    discard c.receive(encodeSettings([(settingsInitialWindowSize, 1'u32)]))
    let sid = c.opened("ab")
    check c.released() == @[(sid, "a")]
    check c.receive(encodeSettings([(settingsInitialWindowSize, 2'u32)])) ==
      encodeSettingsAck()
    check c.released() == @[(sid, "b")]

  test "what is staged tells when it is out":
    let c = newServerConn()
    let sid = c.opened("")
    check c.stage(sid, "abc") == 3
    check c.stage(sid, "de") == 5
    check c.bodySent(sid) == 0
    check c.released() == @[(sid, "abcde")]
    check c.bodySent(sid) == 5
    c.stageEnd(sid)
    check c.sendable                                 # the end of the stream, without DATA
    check c.released() == @[(sid, "")]
    check c.bodySent(sid) == high(int)
    check not c.sendable

  test "what a reset cuts off does not count as sent":
    let c = newServerConn()
    let sid = c.opened("")
    c.stage(sid, "abc")
    discard c.released()
    c.stage(sid, "de")
    discard c.receive(encodeRstStream(sid, errCancel))
    check c.bodySent(sid) == 3

  test "streams share what is released, and take turns when it is little":
    let c = newServerConn()
    discard c.receive(encodeWindowUpdate(0, 1_000_000) &
                      encodeSettings([(settingsInitialWindowSize, 1_000_000'u32)]))
    let a = c.opened(repeat("a", 100_000))
    let b = c.opened(repeat("b", 100_000))
    var got: seq[uint32]
    for _ in 0 ..< 4:                                # one frame each time
      for (sid, _) in c.released(16_384): got.add sid
    check got == @[a, b, a, b]
    var bytes = [0, 0]
    for (sid, data) in c.released(65_536): bytes[ord(sid == b)] += data.len
    check bytes == [32_768, 32_768]

  test "a stream that is over does not hold up the others":
    let c = newServerConn()
    let a = c.opened("a")
    let b = c.opened("b")
    let d = c.opened("d")
    discard c.receive(encodeRstStream(a, errCancel))
    discard c.resetStream(b)
    check c.released() == @[(d, "d")]
    check not c.sendable

suite "h2 incremental response body":
  # The engine drains the body per feed via takeBody (bounded memory) instead of
  # buffering the whole response, decoding content-encoding as chunks arrive.
  let head = @[(":method", "GET"), (":scheme", "https"),
               (":path", "/"), (":authority", "x")]
  proc serverHeaders(sid: uint32, extra: seq[HeaderPair] = @[]): string =
    let enc = HpackEncoder()
    encodeHeaders(sid, enc.encode(@[(":status", "200")] & extra),
                  endStream = false, endHeaders = true)

  test "takeBody drains the body incrementally and contentEncoding says how to decode it":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, head, "")
    discard c.feed(serverHeaders(sid, @[("content-encoding", "gzip"),
                                            ("content-encoding", "br")]))
    check c.contentEncoding(sid) == "gzip, br"
    discard c.feed(encodeData(sid, "hello ", endStream = false))
    check c.takeBody(sid) == "hello "
    check c.takeBody(sid) == ""                      # nothing left until more arrives
    discard c.feed(encodeData(sid, "world", endStream = true))
    check c.takeBody(sid) == "world"
    check c.streamEnded(sid)
    check c.takeResponse(sid).body == ""            # drained, never buffered whole

  test "the size cap counts total body bytes even when drained incrementally":
    let c = newServerConn(maxBody = 10)
    let sid = c.openStream()
    discard c.encodeRequest(sid, head, "")
    discard c.feed(serverHeaders(sid))
    discard c.feed(encodeData(sid, repeat("x", 8), endStream = false))
    check c.takeBody(sid).len == 8                  # drained; resp.body is now empty
    discard c.feed(encodeData(sid, repeat("x", 8), endStream = false))  # total 16 > 10
    check c.streamTooLarge(sid)                     # cap tracks the running total, not the buffer

  test "the cap should leave room for what an encoded body decodes to (#564)":
    let c = newServerConn(maxBody = 10)
    let sid = c.openStream()
    discard c.encodeRequest(sid, head, "")
    discard c.feed(serverHeaders(sid, @[("content-encoding", "gzip")]))
    let frame = repeat('x', 16384)
    for _ in 1 .. 4: discard c.feed(encodeData(sid, frame, endStream = false))
    check not c.streamTooLarge(sid)                 # whoever decodes it applies the cap
    discard c.feed(encodeData(sid, frame, endStream = false))
    check c.streamTooLarge(sid)                     # but nobody seems to

proc hasStreamWindowUpdate(s: string, sid: uint32): bool =
  for f in allFrames(s):
    if f.typ == uint8(ftWindowUpdate) and f.streamId == sid: return true

proc feedBody(c: H2Conn, sid: uint32, total: int): string =
  ## Feed `total` body bytes as a run of DATA frames (each within the max frame
  ## size); return the control bytes the connection emits back.
  var srv = ""
  var left = total
  while left > 0:
    let n = min(16000, left)
    srv.add encodeData(sid, repeat("x", n), endStream = false)
    left -= n
  c.feed(srv)

suite "h2 gated receive window (sink backpressure)":
  # A sinkMode stream holds its receive-window credit until the sink acks
  # consumption, so a slow consumer stalls the peer instead of buffering without
  # bound. > streamReplenish (recvWindowSize div 2 = 4 MiB) so the eager path
  # would otherwise emit a stream WINDOW_UPDATE.
  const overThreshold = 4 * 1024 * 1024 + 16000
  let head = @[(":method", "GET"), (":scheme", "https"),
               (":path", "/"), (":authority", "x")]

  proc respond200(c: H2Conn, sid: uint32) =
    let enc = HpackEncoder()
    discard c.feed(encodeHeaders(sid, enc.encode(@[(":status", "200")]),
                                 endStream = false, endHeaders = true))

  test "a sinkMode stream holds its stream WINDOW_UPDATE until ackRecv":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, head, "")
    c.respond200(sid)
    c.setSinkMode(sid)
    let out1 = c.feedBody(sid, overThreshold)
    check not hasStreamWindowUpdate(out1, sid)      # gated: stream window held despite > threshold
    discard c.takeBody(sid)                         # deliver to the (slow) sink...
    let ack = c.ackRecv(sid, overThreshold)         # ...then ack once it has consumed
    check hasStreamWindowUpdate(ack, sid)           # now the stream window is released

  test "a non-sinkMode stream replenishes its window eagerly (control)":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, head, "")
    c.respond200(sid)
    let out1 = c.feedBody(sid, overThreshold)
    check hasStreamWindowUpdate(out1, sid)          # eager: emitted during feed, no ack needed

  test "a sinkMode stream returns padding overhead to the stream window immediately (#241)":
    # Padded DATA debits the peer's stream window by the WHOLE payload (pad length
    # byte + padding included, RFC 9113 6.9.1), but ackRecv only ever returns the
    # body bytes the sink consumes. The padding overhead must be handed back to the
    # stream window as it arrives -- otherwise it leaks (1 + padLen) per frame and
    # the advertised window drifts to 0, stalling the download. Here NO ackRecv is
    # made, so the only credit that can produce a stream WINDOW_UPDATE is the
    # padding overhead. The pad-length field is a single octet, so padding is capped
    # at 255 bytes/frame (overhead 256); cross the 4 MiB stream-replenish threshold.
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, head, "")
    c.respond200(sid)
    c.setSinkMode(sid)
    var srv = ""
    for _ in 0 ..< (4 * 1024 * 1024 div 256 + 64):   # padding overhead > 4 MiB
      srv.add paddedData(sid, "x", padLen = 255, endStream = false)
    let toSend = c.feed(srv)
    check hasStreamWindowUpdate(toSend, sid)          # padding credit returned despite no ack

suite "h2 graceful GOAWAY does not truncate in-flight streams (#240)":
  # RFC 9113 6.8: on GOAWAY(NO_ERROR) a gracefully shutting-down server still
  # completes streams with id <= lastStreamId. `streamDone` must not report those
  # as done just because `goneAway` is set, or the driver stops reading and returns
  # a truncated body (silent when there is no Content-Length).
  proc respond(c: H2Conn, id: uint32) =
    discard c.feed(encodeHeaders(id, HpackEncoder().encode(@[(":status", "200")]),
                                 endStream = false, endHeaders = true))
  const goAwayNoErrLast1 = "\x00\x00\x00\x01\x00\x00\x00\x00"   # lastId=1, NO_ERROR
  const goAwayProtoLast1 = "\x00\x00\x00\x01\x00\x00\x00\x01"   # lastId=1, PROTOCOL_ERROR

  test "a covered stream keeps reading after GOAWAY(NO_ERROR) and finishes intact":
    let c = newServerConn()
    let id = c.openStream()                       # id 1 <= lastId 1
    c.respond(id)
    discard c.feed(encodeData(id, "part1", endStream = false))
    discard c.feed(encodeFrame(ftGoAway, 0, 0, goAwayNoErrLast1))
    check not c.streamDone(id)                    # still in flight: must not truncate
    discard c.feed(encodeData(id, "part2", endStream = true))
    check c.streamDone(id)                         # completes normally on END_STREAM
    check c.takeResponse(id).body == "part1part2"  # full body, nothing dropped

  test "a stream above lastId is terminal (and unprocessed) under GOAWAY(NO_ERROR)":
    let c = newServerConn()
    discard c.openStream()                        # id 1
    let b = c.openStream()                        # id 3 > lastId 1
    discard c.feed(encodeFrame(ftGoAway, 0, 0, goAwayNoErrLast1))
    check c.streamDone(b)
    check c.streamUnprocessed(b)

  test "a stream whose answer had begun is not called unprocessed, whatever the server says":
    # It would be sent again, a POST too.
    for status in ["103", "200"]:
      for ending in [encodeFrame(ftGoAway, 0, 0, goAwayNoErrLast1), encodeRstStream(3, errRefusedStream)]:
        let c = newServerConn()
        discard c.openStream()                    # id 1
        let b = c.openStream()                    # id 3 > lastId 1
        discard c.feed(encodeHeaders(b, HpackEncoder().encode(@[(":status", status)]),
                                     endStream = false, endHeaders = true))
        discard c.feed(ending)
        check c.streamDone(b)
        check not c.streamUnprocessed(b)
        check c.responseBegan(b)

  test "DATA before the final HEADERS should be a malformed response":
    # It would be put in front of the body, or make a response of status 0.
    for (interim, ended) in [(false, false), (false, true), (true, false), (true, true)]:
      checkpoint $(interim, ended)
      let c = newServerConn()
      let id = c.openStream()
      if interim:
        discard c.feed(encodeHeaders(id, HpackEncoder().encode(@[(":status", "103")]),
                                     endStream = false, endHeaders = true))
      let sent = c.feed(encodeData(id, "early", endStream = ended))
      check sent.contains(encodeRstStream(id, errProtocolError))
      check c.streamReset(id) and not c.streamUnprocessed(id)
      check c.connError.len == 0
      c.respond(id)                               # too late
      check c.takeResponse(id).status == 0
      check c.connError.len == 0

  test "HEADERS after END_STREAM should not change the response":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(serverResponse(id, "200", @[], "all"))
    let sent = c.feed(encodeHeaders(id, HpackEncoder().encode(@[("x-late", "1")]),
                                    endStream = true, endHeaders = true))
    check sent.contains(encodeRstStream(id, errStreamClosed))
    check not c.streamReset(id)
    let resp = c.takeResponse(id)
    check resp.body == "all"
    check resp.trailers.len == 0

  test "malformed response fields should fail the stream, and only that":
    for (what, fields) in [
        ("lengths differ", @[(":status", "200"), ("content-length", "1"), ("content-length", "2")]),
        ("list of lengths", @[(":status", "200"), ("content-length", "1, 2")]),
        ("signed length", @[(":status", "200"), ("content-length", "+1")]),
        ("no number", @[(":status", "200"), ("content-length", "one")]),
        ("empty length", @[(":status", "200"), ("content-length", "")]),
        ("huge length", @[(":status", "200"), ("content-length", "99999999999999999999")]),
        ("two status", @[(":status", "200"), (":status", "204")]),
        ("signed status", @[(":status", "+20")]),
        ("CR", @[(":status", "200"), ("x", "a\rb")]),
        ("LF", @[(":status", "200"), ("x", "a\nset-cookie: b=c")]),
        ("NUL", @[(":status", "200"), ("x", "a\0b")]),
        ("LF in a name", @[(":status", "200"), ("x\ny", "a")]),
        ("request field", @[(":status", "200"), (":path", "/")]),
        ("unknown pseudo-header", @[(":status", "200"), (":x", "y")])]:
      checkpoint what
      let c = newServerConn()
      let id = c.openStream()
      let sent = c.feed(encodeHeaders(id, HpackEncoder().encode(fields),
                                      endStream = false, endHeaders = true))
      check sent.contains(encodeRstStream(id, errProtocolError))
      check c.streamReset(id)
      check c.connError.len == 0

  test "the same Content-Length several times over should count once":
    for value in ["3, 3", "3"]:
      let c = newServerConn()
      let id = c.openStream()
      discard c.feed(encodeHeaders(id, HpackEncoder().encode(@[(":status", "200"),
        ("content-length", value), ("content-length", "3")]), endStream = false,
        endHeaders = true) & encodeData(id, "all", endStream = true))
      check c.streamDone(id) and not c.streamReset(id) and not c.streamLengthMismatch(id)
      let d = newServerConn()
      let other = d.openStream()
      discard d.feed(encodeHeaders(other, HpackEncoder().encode(@[(":status", "200"),
        ("content-length", value)]), endStream = false,
        endHeaders = true) & encodeData(other, "four", endStream = true))
      check d.streamLengthMismatch(other)

  test "thousands of uploads that wait for the window should cost next to nothing":
    # Each of these looked at all of them: minutes.
    const n = 20_000
    let c = newServerConn()
    var line: seq[uint32]
    for _ in 0 ..< n:
      line.add c.openStream()
      c.stage(line[^1], "0123456789")
    let t0 = cpuTime()
    var wire = ""
    c.release(wire)                             # the connection's first 65535 bytes
    let first = wire.len
    for round in 1 .. 2000:
      check c.sendable == false
      c.release(wire)
      c.stageEnd(line[^round])                  # still blocked, so no end either
    check wire.len == first
    var ended = 0
    for i in 0 ..< n:                           # one more upload's worth at a time
      wire.setLen(0)
      discard c.receive(encodeWindowUpdate(0, 10))
      c.release(wire)
      if wire.len > 0: inc ended
    check ended == n - 6553
    check not c.sendable
    check cpuTime() - t0 < 5

  test "a stream that was answered keeps its response whatever a GOAWAY says":
    let c = newServerConn()
    discard c.openStream()                        # id 1
    let b = c.openStream()                        # id 3 > lastId 1
    c.respond(b)
    discard c.feed(encodeData(b, "all", endStream = true))
    discard c.feed(encodeFrame(ftGoAway, 0, 0, goAwayNoErrLast1))
    check not c.streamUnprocessed(b)              # or the request would be sent again
    check c.takeResponse(b).body == "all"

  test "a covered stream is terminal under GOAWAY with a non-NO_ERROR code":
    let c = newServerConn()
    let id = c.openStream()                       # id 1 <= lastId 1, but abrupt teardown
    c.respond(id)
    discard c.feed(encodeData(id, "part", endStream = false))
    discard c.feed(encodeFrame(ftGoAway, 0, 0, goAwayProtoLast1))
    check c.streamDone(id)

proc hasGoAway(s: string): bool =
  for f in allFrames(s):
    if f.typ == uint8(ftGoAway): return true

suite "h2 malformed control frames (DoS hardening)":
  test "a short WINDOW_UPDATE fails the connection instead of crashing":
    # A <4-byte payload used to reach readU32 and raise IndexDefect.
    let c = newServerConn()
    let outp = c.feed(encodeFrame(ftWindowUpdate, 0'u8, 1'u32, ""))
    check hasGoAway(outp)

  test "a short GOAWAY fails the connection instead of crashing":
    let c = newServerConn()
    let outp = c.feed(encodeFrame(ftGoAway, 0'u8, 0'u32, "ab"))  # 2-byte payload
    check hasGoAway(outp)

  test "a WINDOW_UPDATE overflowing the connection window is a FLOW_CONTROL_ERROR":
    let c = newServerConn()
    var outp = c.feed(encodeWindowUpdate(0, 0x7fffffff'u32))
    outp.add c.feed(encodeWindowUpdate(0, 0x7fffffff'u32))  # second push overflows 2^31-1
    check hasGoAway(outp)

  test "a SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1 is a FLOW_CONTROL_ERROR":
    let c = newServerConn()
    let outp = c.feed(encodeSettings(@[(settingsInitialWindowSize, 0xffffffff'u32)]))
    check hasGoAway(outp)

proc headersFrame(streamId: uint32, fields: seq[HeaderPair], endStream: bool): string =
  ## HEADERS-only frame (no DATA) with a caller-controlled END_STREAM flag.
  encodeHeaders(streamId, HpackEncoder().encode(fields), endStream = endStream,
                endHeaders = true)

suite "h2 response length validation":
  test "streamLengthMismatch should flag a body shorter than the declared Content-Length":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(headersFrame(id, @[(":status", "200"), ("content-length", "100")], false) &
                   encodeData(id, "x".repeat(40), endStream = true))
    check c.streamDone(id)
    check c.streamLengthMismatch(id)          # 40 != 100, cleanly ended -> malformed

  test "streamLengthMismatch should flag a longer body too":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(serverResponse(id, "200", @[("content-length", "3")], "hello"))
    check c.streamLengthMismatch(id)          # 5 != 3

  test "streamLengthMismatch should be false when the body matches Content-Length":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(serverResponse(id, "200", @[("content-length", "5")], "hello"))
    check not c.streamLengthMismatch(id)

  test "streamLengthMismatch should be false without a Content-Length":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(serverResponse(id, "200", @[], "hello"))
    check not c.streamLengthMismatch(id)

  test "streamLengthMismatch should be false for a 204 with Content-Length and no body":
    let c = newServerConn()
    let id = c.openStream()
    discard c.feed(headersFrame(id, @[(":status", "204"), ("content-length", "100")], true))
    check c.streamDone(id)
    check not c.streamLengthMismatch(id)

  test "streamLengthMismatch should be false for a HEAD response with Content-Length":
    let c = newServerConn()
    let id = c.openStream()
    discard c.encodeRequest(id, @[(":method", "HEAD"), (":scheme", "https"),
                                  (":path", "/"), (":authority", "h")], "")  # marks isHead
    discard c.feed(headersFrame(id, @[(":status", "200"), ("content-length", "100")], true))
    check c.streamDone(id)
    check not c.streamLengthMismatch(id)

suite "h2 frame validation (RFC 9113)":
  test "a SETTINGS length not a multiple of 6 is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeFrame(ftSettings, 0, 0, "\x00\x01\x00"))   # 3-byte payload
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a SETTINGS ACK carrying a payload is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeFrame(ftSettings, flagAck, 0, "\x00\x01\x00\x00\x00\x00"))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a SETTINGS on a non-zero stream is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeFrame(ftSettings, 0, 1'u32, ""))
    check c.connError.len > 0

  test "a PING with a length other than 8 is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeFrame(ftPing, 0, 0, "short"))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a PING on a non-zero stream is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeFrame(ftPing, 0, 1'u32, "\x00\x00\x00\x00\x00\x00\x00\x00"))
    check c.connError.len > 0

  test "DATA on stream 0 is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeFrame(ftData, 0, 0, "x"))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a WINDOW_UPDATE increment of 0 on the connection is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeWindowUpdate(0, 0))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a WINDOW_UPDATE increment of 0 on a stream resets that stream":
    let c = newServerConn()
    let id = c.openStream()
    let toSend = c.feed(encodeWindowUpdate(id, 0))
    check c.streamReset(id)
    check firstFrameOfType(toSend, ftRstStream)
    check c.connError.len == 0                 # a stream error, not a connection error

  test "a RST_STREAM with a length other than 4 is a connection error":
    let c = newServerConn()
    let id = c.openStream()
    let toSend = c.feed(encodeFrame(ftRstStream, 0, id, "\x00\x00\x00"))
    check c.connError.len > 0

  test "a CONTINUATION with no open header block is a connection error":
    let c = newServerConn()
    let id = c.openStream()
    let toSend = c.feed(encodeContinuation(id, "x", endHeaders = true))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a frame interleaved inside an open header block is a connection error":
    let c = newServerConn()
    let id = c.openStream()
    var toSend = c.feed(encodeHeaders(id, "partial", endStream = false, endHeaders = false))
    toSend.add c.feed(encodeData(id, "x", endStream = false))   # DATA before the CONTINUATION
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a SETTINGS_MAX_FRAME_SIZE above 2^24-1 is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeSettings({settingsMaxFrameSize: 0x1000000'u32}))  # 2^24
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a SETTINGS_MAX_FRAME_SIZE below 2^14 is a connection error":
    let c = newServerConn()
    check c.feed(encodeSettings({settingsMaxFrameSize: 16383'u32})).len > 0
    check c.connError.len > 0

  test "a SETTINGS_ENABLE_PUSH other than 0 from a server is a connection error (#625)":
    for value in [1'u32, 2]:
      let c = newServerConn()
      let toSend = c.feed(encodeSettings({settingsEnablePush: value}))
      check c.connError.len > 0
      check firstFrameOfType(toSend, ftGoAway)
    let c = newServerConn()
    discard c.feed(encodeSettings({settingsEnablePush: 0'u32}))
    check c.connError == ""

  test "SETTINGS_ENABLE_CONNECT_PROTOCOL is 0 or 1, and does not go back to 0 (#625)":
    for (values, good) in {@[0'u32]: true, @[0'u32, 1]: true, @[1'u32, 1]: true,
                           @[2'u32]: false, @[1'u32, 0]: false, @[1'u32, 2]: false}:
      let c = newServerConn()
      for value in values:
        discard c.feed(encodeSettings({settingsEnableConnectProtocol: value}))
      check (c.connError == "") == good

  test "PRIORITY is ignored on any stream but 0, where it is a connection error (#625)":
    for id in [0'u32, 1, 2, 7]:
      let c = newServerConn()
      discard c.openStream()
      let toSend = c.feed(encodeFrame(ftPriority, 0, id, "\0\0\0\0\x10"))
      check (c.connError.len > 0) == (id == 0)
      check firstFrameOfType(toSend, ftGoAway) == (id == 0)

  test "a frame on a stream that was never opened is a connection error (#625)":
    for id in [2'u32, 5]:                       # the server's, and one of ours to come
      for frame in [encodeData(id, "x", endStream = false), encodeData(id, "", endStream = true),
                    encodeRstStream(id, errCancel), encodeWindowUpdate(id, 1),
                    encodeWindowUpdate(id, 0)]:
        let c = newServerConn()
        discard c.openStream()                  # id 1
        discard c.takeResponse(c.openStream())  # id 3, which is over
        let late = frame[0 ..< 5] & "\0\0\0\x03" & frame[9 .. ^1]
        discard c.feed(late)                    # there it may still arrive
        check c.connError == ""
        check firstFrameOfType(c.feed(frame), ftGoAway)
        check c.connError.len > 0

  test "a bad WINDOW_UPDATE does not take back a response that is complete (#623)":
    for bad in [@[0'u32], @[0x7fffffff'u32, 0x7fffffff]]:
      for answeredEarly in [false, true]:
        let c = newServerConn()
        let id = c.openStream()
        discard c.encodeRequest(id, @[(":method", "POST")], 'x'.repeat(if answeredEarly: 100_000 else: 1))
        var wire = serverResponse(id, "200", @[], "all")
        for inc in bad: wire.add encodeWindowUpdate(id, inc)
        discard c.feed(wire)
        check c.connError == ""
        check not c.streamReset(id)
        check c.takeResponse(id).body == "all"

  test "HEADERS on a server-initiated (even) stream is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeHeaders(2'u32, "x", endStream = false, endHeaders = true))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "HEADERS on an idle (never-opened) stream is a connection error":
    let c = newServerConn()
    let toSend = c.feed(encodeHeaders(7'u32, "x", endStream = false, endHeaders = true))
    check c.connError.len > 0

  test "a late frame on an already-completed stream is tolerated (not a connection error)":
    let c = newServerConn()
    let id = c.openStream()                 # id=1; nextId becomes 3
    discard c.feed(serverResponse(id, "200", @[], "hi"))
    discard c.takeResponse(id)              # completes and removes the stream
    # A real peer's trailing HEADERS is a valid HPACK block: it is decoded (to keep
    # the connection-wide dynamic table in sync, #235) and discarded, not skipped.
    discard c.feed(encodeHeaders(id, (HpackEncoder()).encode(@[("x", "1")]),
                                 endStream = true, endHeaders = true))  # id=1 < nextId
    check c.connError.len == 0

  test "a late HEADERS block on a completed stream still updates the HPACK table (#235)":
    # The whole point of #235: a header block on a reset/gone stream must still be
    # decoded so the shared dynamic table stays in sync. Here the block on the gone
    # stream adds an entry with incremental indexing; a later block on a live stream
    # references that entry by its dynamic index (62, the first dynamic slot). If the
    # gone-stream block were skipped (the bug), the decoder's table would lack the
    # entry and the index would resolve wrong or raise COMPRESSION_ERROR.
    #
    # The stock encoder only emits static-indexed / literal-without-indexing fields,
    # so we hand-build the raw HPACK: a literal-with-incremental-indexing field
    # (0x40, new name) and an indexed field (0x80 | index).
    proc litIncr(name, value: string): string =
      result = "\x40" & char(name.len) & name & char(value.len) & value
    proc indexed(idx: int): string = $char(0x80 or idx)
    let c = newServerConn()
    let id1 = c.openStream()
    discard c.feed(serverResponse(id1, "200", @[], "hi"))
    discard c.takeResponse(id1)             # stream removed (gone); adds nothing to the table
    # Late block on the gone stream inserts ("x-trace", "abc") at dynamic index 62.
    discard c.feed(encodeHeaders(id1, litIncr("x-trace", "abc"),
                                 endStream = true, endHeaders = true))
    check c.connError.len == 0
    # New live stream: :status 200 (static index 8) then the dynamic reference (62).
    let id2 = c.openStream()
    discard c.feed(encodeHeaders(id2, indexed(8) & indexed(62),
                                 endStream = true, endHeaders = true))
    check c.connError.len == 0
    check ("x-trace", "abc") in c.respSnapshot(id2).headers

suite "h2 DATA decoded straight off the frame buffer (#400)":
  # The DATA payload is copied from the decoder buffer into the response body with
  # no intermediate string, and the decoder compacts its buffer in place instead of
  # reslicing it. Transport reads land wherever they land, so the frame boundaries
  # in these tests deliberately never align with the chunk boundaries.
  proc bodyOf(streamId: uint32, chunks: seq[string], sink: bool): (string, H2Conn) =
    ## Drive `chunks` through `feed` on a fresh connection whose stream is already
    ## responding 200, draining with takeBody (and acking, in sink mode) like the
    ## streamed-download driver does. Returns the reassembled body.
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"),
                                   (":path", "/"), (":authority", "x")], "")
    if sink: c.setSinkMode(sid)
    discard c.feed(headForStream(sid))
    var body = ""
    for chunk in chunks:
      discard c.feed(chunk)
      let got = c.takeBody(sid)
      if got.len > 0:
        body.add got
        if sink: discard c.ackRecv(sid, got.len)
    (body, c)

  proc split(s: string, size: int): seq[string] =
    var off = 0
    while off < s.len:
      let n = min(size, s.len - off)
      result.add s[off ..< off + n]
      off += n

  proc dataRun(sid: uint32, frameLen, frames: int): (string, string) =
    ## `frames` DATA frames of `frameLen` bytes with distinguishable content, plus
    ## the body they should reassemble to.
    for i in 0 ..< frames:
      let payload = repeat(char(ord('a') + i mod 26), frameLen)
      result[0].add encodeData(sid, payload, endStream = i == frames - 1)
      result[1].add payload

  test "a 1 MiB body of 16 KiB DATA frames should survive 64 KiB reads byte-exactly":
    # 64 KiB reads never align with 16393-byte frames, so almost every read ends
    # mid-frame and exercises the buffer compaction.
    let (wire, want) = dataRun(1'u32, 16384, 64)
    let (body, c) = bodyOf(1'u32, split(wire, 65536), sink = true)
    check body == want
    check body.len == 1024 * 1024
    check c.streamEnded(1'u32)
    check c.connError.len == 0

  test "the same body should survive 1-byte and 7-byte reads":
    let (wire, want) = dataRun(1'u32, 300, 40)
    for size in [1, 7]:
      let (body, c) = bodyOf(1'u32, split(wire, size), sink = false)
      check body == want
      check c.connError.len == 0

  test "the size cap should count the body delivered through the zero-copy path":
    # bodyTotal is accumulated per frame, independent of the drained buffer.
    let (wire, _) = dataRun(1'u32, 16384, 8)
    let c = newServerConn(maxBody = 16384 * 4)
    let sid = c.openStream()
    discard c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"),
                                   (":path", "/"), (":authority", "x")], "")
    discard c.feed(headForStream(sid))
    for chunk in split(wire, 4096):
      discard c.feed(chunk)
      discard c.takeBody(sid)
    check c.streamTooLarge(sid)

  test "padded DATA split across reads should still be unpadded":
    var wire = ""
    var want = ""
    for i in 0 ..< 8:
      let payload = repeat(char(ord('A') + i), 1000)
      wire.add paddedData(1'u32, payload, padLen = 13, endStream = i == 7)
      want.add payload
    for size in [1, 37, 512]:
      let (body, c) = bodyOf(1'u32, split(wire, size), sink = false)
      check body == want
      check c.connError.len == 0

  test "DATA in the same read as its HEADERS should be delivered":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"),
                                   (":path", "/"), (":authority", "x")], "")
    var srv = headForStream(sid)
    srv.add encodeData(sid, "one", endStream = false)
    srv.add encodeData(sid, "two", endStream = true)
    discard c.feed(srv)
    check c.takeBody(sid) == "onetwo"       # both frames of one read, in order
    check c.streamEnded(sid)

  test "a body larger than one read should replenish both windows exactly once per batch":
    # Flow-control accounting must not shift with the decoding change: the control
    # bytes the connection emits are compared against the pre-#400 accounting, which
    # is one connection WINDOW_UPDATE per connReplenish (4 MiB) of DATA.
    const total = 8 * 1024 * 1024
    let (wire, want) = dataRun(1'u32, 16384, total div 16384)
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"),
                                   (":path", "/"), (":authority", "x")], "")
    discard c.feed(headForStream(sid))
    var ctrl = ""
    var body = ""
    for chunk in split(wire, 65536):
      ctrl.add c.feed(chunk)
      body.add c.takeBody(sid)
    check body == want
    var connUpdates = 0
    var credited = 0
    for f in allFrames(ctrl):
      if f.typ == uint8(ftWindowUpdate) and f.streamId == 0'u32:
        inc connUpdates
        credited += int(readU32(f.payload, 0))
    check connUpdates == 2                  # 8 MiB of DATA over a 4 MiB batch threshold
    check credited == total

  test "DATA on stream 0 split across reads should still fail the connection":
    let c = newServerConn()
    let wire = encodeData(0'u32, "boom", endStream = false)
    var toSend = ""
    for chunk in split(wire, 3): toSend.add c.feed(chunk)
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "DATA after END_STREAM should still RST with STREAM_CLOSED":
    let c = newServerConn()
    let sid = c.openStream()
    discard c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"),
                                   (":path", "/"), (":authority", "x")], "")
    var srv = headForStream(sid)
    srv.add encodeData(sid, "done", endStream = true)
    discard c.feed(srv)
    check c.takeBody(sid) == "done"
    let toSend = c.feed(encodeData(sid, "stray", endStream = false))
    check c.takeBody(sid) == ""             # the stray bytes never reach the body
    check firstFrameOfType(toSend, ftRstStream)
    check c.connError.len == 0              # a stream error, not a connection one

  test "DATA before the server SETTINGS preface should still fail the connection":
    let c = initH2Conn()                    # deliberately NOT pre-fed a preface
    let toSend = c.feed(encodeData(1'u32, "early", endStream = false))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "DATA inside an open CONTINUATION block should still fail the connection":
    let c = newServerConn()
    let sid = c.openStream()
    var toSend = c.feed(encodeHeaders(sid, "partial", endStream = false,
                                      endHeaders = false))
    toSend.add c.feed(encodeData(sid, "x", endStream = false))
    check c.connError.len > 0
    check firstFrameOfType(toSend, ftGoAway)

  test "a rejected DATA frame should still be consumed from the decoder":
    # Everything after the fatal frame is dropped, but the decoder must keep
    # advancing or `feed` would spin on the same frame forever.
    let c = initH2Conn()
    var srv = encodeData(1'u32, "early", endStream = false)   # fails the preface gate
    srv.add encodeData(1'u32, "more", endStream = false)
    srv.add encodePing("01234567")
    discard c.feed(srv)                     # must terminate
    check c.connError.len > 0

suite "h2 DATA body capacity is per stream, not per read (#408)":
  # A body is sized once per feed batch. The hint must cover what THIS stream is
  # about to receive, not everything still buffered for the whole connection:
  # sizing to the buffer gave every stream in a multiplexed read a read-sized
  # string, which `takeBody` then handed to the sink to hold.
  proc sinkStreams(c: H2Conn, n: int): seq[uint32] =
    for _ in 0 ..< n:
      let sid = c.openStream()
      discard c.encodeRequest(sid, @[(":method", "GET"), (":scheme", "https"),
                                     (":path", "/"), (":authority", "x")], "")
      c.setSinkMode(sid)
      discard c.feed(headForStream(sid))
      result.add sid

  test "one read of small DATA for 50 streams should not size 50 bodies to the read":
    # 50 SSE-shaped subscriptions on one mux, each getting a ~100-byte frame in the
    # same transport read. Before the fix every body was newStringOfCap(remaining),
    # so the live capacity was ~50x the bytes delivered.
    const streams = 50
    const chunk = 100
    let c = newServerConn()
    let ids = c.sinkStreams(streams)
    var wire = ""
    for sid in ids: wire.add encodeData(sid, repeat('x', chunk), endStream = false)
    discard c.feed(wire)
    var delivered = 0
    var capacity = 0
    for sid in ids:
      let got = c.takeBody(sid)
      check got == repeat('x', chunk)       # still byte-exact
      delivered += got.len
      capacity += got.capacity
      discard c.ackRecv(sid, got.len)
    check c.connError.len == 0
    check delivered == streams * chunk
    check capacity <= delivered * 2         # was ~ streams * wire.len

  test "interleaved DATA for two streams should stay bounded and byte-exact":
    let c = newServerConn()
    let ids = c.sinkStreams(2)
    var wire = ""
    for i in 0 ..< 20:
      for sid in ids: wire.add encodeData(sid, repeat(char(ord('a') + i), 200),
                                          endStream = false)
    discard c.feed(wire)
    var want = ""
    for i in 0 ..< 20: want.add repeat(char(ord('a') + i), 200)
    for sid in ids:
      let got = c.takeBody(sid)
      check got == want
      check got.capacity <= got.len * 2     # amortized growth, not the whole read
      discard c.ackRecv(sid, got.len)
    check c.connError.len == 0

  test "a single-stream read of back-to-back DATA should still be sized once (#400)":
    # The #400 fast path: contiguous DATA for one stream is one run, so the body is
    # allocated once for the whole read and never regrows.
    const frames = 3
    const frameLen = 16384
    let c = newServerConn()
    let sid = c.sinkStreams(1)[0]
    var wire = ""
    for i in 0 ..< frames: wire.add encodeData(sid, repeat('z', frameLen),
                                               endStream = false)
    discard c.feed(wire)
    let got = c.takeBody(sid)
    check got.len == frames * frameLen
    check got.capacity == got.len           # exactly the run: no regrowth, no slack
    check c.connError.len == 0

  test "the run hint should stop at another stream's frames, not at the read end":
    # One 64 KiB-ish read: a run for stream A, then a small frame for stream B.
    # B must be sized for its own 10 bytes, not for what A left in the buffer.
    let c = newServerConn()
    let ids = c.sinkStreams(2)
    var wire = encodeData(ids[1], "0123456789", endStream = false)
    wire.add encodeData(ids[0], repeat('a', 16384), endStream = false)
    wire.add encodeData(ids[0], repeat('a', 16384), endStream = false)
    discard c.feed(wire)
    let b = c.takeBody(ids[1])
    check b == "0123456789"
    check b.capacity <= 64                  # not the 32 KiB of stream A behind it
    let a = c.takeBody(ids[0])
    check a.len == 2 * 16384
    check a.capacity == a.len
    check c.connError.len == 0
