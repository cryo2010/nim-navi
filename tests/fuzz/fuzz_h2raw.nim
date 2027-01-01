## Fuzz target: the HTTP/2 connection state machine against a hostile server.
##
## `h2conn` sends valid responses only. Here the input is a script of frames, well-formed or
## not, over several streams, between actions of the client (open, upload, read, cancel).
## Whatever the server sends:
##
## - the result does not depend on how the bytes are cut into reads
## - receive credit is conserved: a leak would stall a long-lived connection
## - no DATA goes out on a stream that navi has ended or reset, or over the send window
## - a body stays within its cap
## - unless the connection itself has failed, a new request on it still works
import std/[importutils, tables]
import navi/proto/h2/[conn, frame, hpack]
from navi/core/headers import wireCap
include ./fuzzlib

privateAccess(H2Conn)
privateAccess(typeof(H2Conn().streams.getOrDefault(0)[]))

const
  bodyCap = 3000
  streamWindow = 20_000
  connWindow = 70_000
  request = @[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "a")]

type Session = object
  c: H2Conn
  split: bool
  seed: int
  ids: seq[uint32]
  ended: Table[uint32, bool]       ## the streams whose send side navi has closed
  granted: int                     ## what the server lets navi send on the connection
  control: string                  ## all that `receive` returned
  results: seq[H2Response]

proc sent(s: var Session, wire: string) =
  ## Check what navi sends, as a strict server would.
  var d: FrameDecoder
  var f: Frame
  d.feed(wire)
  while d.next(f):
    if f.typ == uint8(ftData):
      doAssert not s.ended.getOrDefault(f.streamId), "DATA after the end of the stream"
      s.granted -= f.payload.len
      doAssert s.granted >= 0, "DATA over the connection send window"
    if f.typ == uint8(ftRstStream) or
       (f.typ in [uint8(ftData), uint8(ftHeaders)] and (f.flags and flagEndStream) != 0):
      s.ended[f.streamId] = true
  # A larger frame than 16384 bytes may be allowed by the server, but navi's own decoder
  # does not take one.
  doAssert d.remaining == 0 or s.c.maxFrameSize > defaultMaxFrameSize,
    "navi sent a broken frame"

proc check(s: Session) =
  let c = s.c
  if c.fatal.len > 0: return
  doAssert c.connRecvWindow + c.connRecvPending == connWindow, "connection credit leaked"
  doAssert c.connSendWindow >= 0
  for id, st in c.streams:
    if st.ended: continue
    if not st.sinkMode:
      doAssert st.recvWindow + st.recvPending == streamWindow, "stream credit leaked"
      doAssert st.resp.body.len <= (if st.encoded: wireCap(bodyCap) else: bodyCap),
        "body over the cap"
    else: doAssert st.recvWindow + st.recvPending <= streamWindow, "too much stream credit"

proc receive(s: var Session, wire: string) =
  proc take(s: var Session, piece: string) =
    let before = s.c.connSendWindow
    let control = s.c.receive(piece)
    s.granted += s.c.connSendWindow - before
    s.control.add control
    s.sent(control)
    s.check()
  if s.split:
    for piece in wire.slices(s.seed): s.take(piece)
  else: s.take(wire)

proc open(s: var Session, how: int) =
  let c = s.c
  if c.streams.len >= 8 or not c.canReuse: return
  let id = if (how and 1) != 0: c.openTunnelStream() else: c.openStream()
  s.ids.add id
  var head = request
  if (how and 2) != 0: head[0][1] = "HEAD"
  let upload = (how and 4) != 0
  s.sent(c.encodeRequestHead(id, head, endStream = not upload))

proc runScript(input: string, split: bool): Session =
  result = Session(c: initH2Conn(bodyCap, streamWindow, connWindow), split: split,
                   seed: splitSeed(input), granted: 65535)
  template s: untyped = result
  let c = s.c
  var cur = Cursor(data: input)
  s.open(cur.nextByte)
  if not cur.chance(16): s.receive(encodeSettings([]))
  var wire = ""
  while not cur.done:
    let op = cur.nextByte
    # The low ids are the streams of the script, the others idle, even or gone.
    let id = uint32(cur.nextByte mod 20)
    if (op and 15) >= 10 and wire.len > 0:      # the client acts: first what has arrived
      s.receive(wire)
      wire = ""
    case op and 15
    of 0, 1:                                   # any frame at all
      let typ = uint8(cur.nextByte mod 12)
      let flags = uint8(cur.nextByte)
      wire.add encodeFrame(typ, flags, id, cur.nextBytes(cur.nextByte))
    of 2, 3:                                   # a header block that decodes
      let what = cur.nextByte
      var fields = @[(":status", ["200", "103", "204", "304", "500", "99", "2x0", "100"][what and 7])]
      if (what and 8) != 0: fields.setLen(0)   # trailers
      if (what and 16) != 0:
        fields.add ("content-length", $(cur.nextByte * 16))
      if (what and 32) != 0: fields.add (cur.nextBytes(cur.nextByte and 15),
                                         cur.nextBytes(cur.nextByte and 31))
      if (what and 64) != 0: fields.add ("content-encoding", "gzip")
      wire.add encodeHeaders(id, HpackEncoder().encode(fields),
                             endStream = (op and 16) != 0, endHeaders = (op and 32) == 0)
    of 4, 5:                                   # DATA, more than a short input could hold
      let flags = uint8(cur.nextByte) and (flagEndStream or flagPadded)
      wire.add encodeFrame(ftData, flags, id, char(cur.nextByte) & newString(cur.nextByte * 64))
    of 6: wire.add encodeWindowUpdate(id, uint32(cur.nextByte) shl (cur.nextByte and 31))
    of 7:
      wire.add encodeSettings([(uint16(cur.nextByte mod 10),
                                uint32(cur.nextByte) shl (cur.nextByte and 31))])
    of 8: wire.add encodeRstStream(id, uint32(cur.nextByte and 15))
    of 9:                                      # bytes that need not be frames
      if (op and 0xf0) == 0x90: wire.add cur.nextBytes(cur.nextByte)
      else: wire.add encodeGoAway(id, uint32(cur.nextByte and 1))
    of 10: s.open(op shr 4)
    of 11: c.stage(id, newString(cur.nextByte * 1024))
    of 12: c.stageEnd(id, if (op and 16) != 0: @[("x-t", "1")] else: @[])
    of 13:
      var data = ""
      if c.fatal.len == 0: c.release(data, 1 + cur.nextByte * 128)
      s.sent(data)
    of 14:
      let body = c.takeBody(id)
      if id in c.streams and c.streams[id].sinkMode: s.sent(c.ackRecv(id, body.len))
      s.results.add H2Response(body: body)
    else:
      s.sent(c.resetStream(id))
    s.check()
  s.receive(wire)
  if c.fatal.len == 0:
    var data = ""
    c.release(data)
    s.sent(data)
  for id in s.ids:
    if id in c.streams:
      let r = H2Response(status: ord(c.streamReset(id)) * 4 + ord(c.streamDone(id)) * 2 +
                         ord(c.streamUnprocessed(id)))
      s.results.add r
      s.results.add c.takeResponse(id)
  # The canary: the connection is fine, says navi, and no frame or header block is open.
  if c.canReuse and c.contHeaderStream == 0 and c.frames.remaining == 0 and c.sawFirstFrame:
    let id = c.openStream()
    s.sent(c.encodeRequest(id, request, ""))
    let headerBlock = HpackEncoder().encode(@[(":status", "200"), ("x-a", "b")])
    s.receive(encodeHeaders(id, headerBlock[0 .. 1], endStream = false, endHeaders = false) &
              encodeContinuation(id, headerBlock.substr(2), endHeaders = true) &
              encodeData(id, "canary", endStream = true))
    doAssert c.fatal.len == 0, "the next request fails: " & c.fatal
    doAssert c.streamDone(id) and not c.streamReset(id), "the next response does not end"
    let r = c.takeResponse(id)
    doAssert r.status == 200 and r.body == "canary" and r.headers == @[("x-a", "b")],
      "the next response is wrong: " & $r

fuzzMain:
  let whole = runScript(input, split = false)
  let pieces = runScript(input, split = true)
  doAssert whole.c.fatal == pieces.c.fatal,
    "the split changes the connection: " & whole.c.fatal & " / " & pieces.c.fatal
  doAssert whole.control == pieces.control, "the split changes what navi answers"
  doAssert whole.results == pieces.results, "the split changes a response"
