## Fuzz target: the HTTP/2 connection state machine against a hostile server.
##
## `h2conn` sends valid responses only. Here the input is a script of frames, well-formed or
## not, over several streams, between actions of the client (open, upload, read, cancel).
## The target keeps the books of the server from the bytes alone (`Server`), since a check
## against navi's own counters would share their mistakes. Whatever the server sends:
##
## - the result does not depend on how the bytes are cut into reads
## - what has to be a connection error is one
## - every PING and SETTINGS is answered
## - DATA goes out within both send windows and the frame size limit, not after the end of
##   its stream, and with the bytes of its own upload in order; none stalls with credit left
## - receive credit is conserved: a leak would stall a long-lived connection
## - a body has the bytes of its own stream, without padding, and stays within its cap
## - a response does not change after its end, and trailers are the end
## - a request is safe to repeat only if the server said so
## - the HPACK table stays in step, also over the header blocks of streams that are gone
## - unless the connection itself has failed, a new request on it still works
import std/[deques, importutils, sets, strutils, tables]
import navi/proto/h2/[conn, frame, hpack]
from navi/core/headers import maxHeaderListBytes, wireCap
include ./fuzzlib

privateAccess(H2Conn)
privateAccess(typeof(H2Conn().streams.getOrDefault(0)[]))
privateAccess(HpackDecoder)

const
  bodyCap = 3000
  streamWindow = 20_000
  connWindow = 70_000
  maxHeaderWire = 8 * maxHeaderListBytes     # where navi takes a header block for a flood
  request = @[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "a")]
  bulkBudget = 2 * maxHeaderWire - 1            # room for one `largeBlock`, which takes long
  tapePeriod = 251                           # prime: a shift by a power of two shows

let tape = block:
  ## What uploads consist of. Each stream starts at another place, see `tapeAt`.
  var s = newString(64 * 1024 + tapePeriod)
  for i in 0 ..< s.len: s[i] = char(i mod tapePeriod)
  s

type
  Server = object
    ## What the server knows from the bytes that it has sent and received.
    decoder: FrameDecoder
    sawSettings: bool
    mustFail: string               ## a connection error that navi has to notice
    sendCredit: int                ## what navi may send on the connection,
    streamCredit: Table[uint32, int]   ## and on each stream
    initialWindow, maxFrameSize: int
    closed: HashSet[uint32]        ## the streams on which navi may send no more
    recvCredit: int                ## what the server may send on the connection
    unanswered: Deque[string]      ## PING payloads, "" for SETTINGS
    openBlock: uint32              ## the stream of an unfinished header block
    headerBlock: string
    headerWire: int
    table: HpackDecoder
    lastProcessed: int             ## from GOAWAY
    refused: HashSet[uint32]

  Session = object
    c: H2Conn
    server: Server
    split: bool                    ## cut what the server sends into pieces
    seed: int
    ids: seq[uint32]
    staged, framed: Table[uint32, int]   ## upload bytes given to navi, and seen on the wire
    settled: Table[uint32, (int, int, bool)]   ## the responses that have ended
    bulk: int                      ## bytes that the script may still make out of nothing, or
                                   ## a long one would run out of memory
    outgoing: string               ## all that navi sent
    results: seq[H2Response]

proc mark(id: uint32): char = char(id and 0xff)
  ## The byte that the bodies of a stream consist of.

proc marked(payload: string, id: uint32, flags: uint8): string =
  ## A DATA payload of the same shape, with the padding unlike any content.
  result = repeat(mark(id), payload.len)
  if (flags and flagPadded) != 0 and payload.len > 0:
    result[0] = payload[0]
    for i in max(1, payload.len - ord(payload[0])) ..< payload.len: result[i] = '\xff'

proc tapeAt(id: uint32, pos: int): int = (int(id) * 7 + pos) mod tapePeriod

proc isUpload(wire: string, first, n: int, id: uint32, pos: int): bool =
  ## Whether `wire[first ..< first + n]` is the upload of the stream from `pos` on.
  var done = 0
  while done < n:
    let take = min(n - done, 64 * 1024)
    if not equalMem(unsafeAddr wire[first + done], unsafeAddr tape[tapeAt(id, pos + done)], take):
      return false
    done += take
  true

proc sent(s: var Session, wire: string) =
  ## Check what navi sends, as a strict server would. For the run in one piece only, as the
  ## other has to send the same.
  s.outgoing.add wire
  if s.split: return
  template server: untyped = s.server
  var at = 0
  while at < wire.len:
    doAssert at + 9 <= wire.len, "navi sent a broken frame"
    let n = int(readU32(wire, at) shr 8)
    let typ = uint8(wire[at + 3])
    let ends = typ in [uint8(ftData), uint8(ftHeaders)] and
               (uint8(wire[at + 4]) and flagEndStream) != 0
    let id = readU32(wire, at + 5)
    let first = at + 9
    at = first + n
    doAssert at <= wire.len, "navi sent a broken frame"
    doAssert n <= server.maxFrameSize, "a frame over the size limit of the server"
    case typ
    of uint8(ftData), uint8(ftHeaders):
      doAssert id notin server.closed, "a frame after the end of its stream"
      if typ == uint8(ftData) and n > 0:
        server.sendCredit -= n
        server.streamCredit[id] -= n
        doAssert server.sendCredit >= 0, "DATA over the send window of the connection"
        doAssert server.streamCredit[id] >= 0, "DATA over the send window of the stream"
        let pos = s.framed.getOrDefault(id)
        doAssert wire.isUpload(first, n, id, pos), "these are not the bytes of the upload"
        s.framed[id] = pos + n
      if ends:
        doAssert s.framed.getOrDefault(id) == s.staged.getOrDefault(id), "the upload is cut off"
        server.closed.incl id
    of uint8(ftRstStream): server.closed.incl id
    of uint8(ftPing), uint8(ftSettings):
      let answer = wire.substr(first, at - 1)
      doAssert (uint8(wire[first - 5]) and flagAck) != 0
      doAssert server.unanswered.len > 0 and server.unanswered.popFirst() == answer,
        "a wrong answer"
    of uint8(ftWindowUpdate):
      if id == 0: server.recvCredit += int(readU32(wire, first))
    else: discard

proc headerFragment(f: Frame, fragment: var string): bool =
  ## The payload of a HEADERS or CONTINUATION without padding and priority. False if it is
  ## too short for them.
  var first = 0
  var stop = f.payload.len
  if f.typ == uint8(ftHeaders):
    if (f.flags and flagPadded) != 0:
      if stop == 0: return false
      first = 1
      stop -= ord(f.payload[0])
    if (f.flags and flagPriority) != 0: first += 5
  if stop < first: return false
  fragment = f.payload.substr(first, stop - 1)
  true

proc connectionError(server: var Server, f: Frame, nextId: uint32): string =
  ## Enter a frame that the server has sent into its books. Returns why navi has to fail the
  ## connection, or "". (The size errors of `FrameDecoder` are `fuzz_frame`'s.)
  let id = f.streamId
  let idle = id != 0 and (id mod 2 == 0 or id >= nextId)
  if not server.sawSettings and f.typ != uint8(ftSettings): return "no SETTINGS at first"
  server.sawSettings = true
  if (f.typ == uint8(ftContinuation)) != (server.openBlock != 0) or
     (server.openBlock != 0 and id != server.openBlock): return "CONTINUATION out of place"
  case f.typ
  of uint8(ftData):
    if id == 0 or idle: return "DATA on a stream that is not open"
    server.recvCredit -= f.payload.len
  of uint8(ftHeaders), uint8(ftContinuation):
    if id == 0 or idle: return "HEADERS on a stream that is not open"
    var fragment: string
    if not f.headerFragment(fragment): return "HEADERS too short"
    if f.typ == uint8(ftHeaders):
      server.headerBlock.setLen(0)
      server.headerWire = 0
    server.headerBlock.add fragment
    server.headerWire += 9 + f.payload.len
    if server.headerWire > maxHeaderWire: return "a flood of CONTINUATION"
    server.openBlock = id
    if (f.flags and flagEndHeaders) != 0:
      server.openBlock = 0
      var none: seq[HeaderPair]
      try: discard server.table.decode(server.headerBlock, none, keep = false)
      except ValueError: return "a header block that does not decode"
  of uint8(ftRstStream):
    if id == 0 or idle or f.payload.len != 4: return "bad RST_STREAM"
    server.closed.incl id
    if readU32(f.payload, 0) == errRefusedStream: server.refused.incl id
  of uint8(ftSettings):
    if id != 0 or f.payload.len mod 6 != 0: return "bad SETTINGS"
    if (f.flags and flagAck) != 0:
      return if f.payload.len > 0: "SETTINGS ACK with a payload" else: ""
    for (key, value) in parseSettings(f.payload):
      case key
      of settingsEnablePush:
        if value != 0: return "a server that wants to be pushed to"
      of settingsInitialWindowSize:
        if value > 0x7fffffff'u32: return "a window too large"
        for credit in server.streamCredit.mvalues: credit += int(value) - server.initialWindow
        server.initialWindow = int(value)
      of settingsMaxFrameSize:
        if value < 16384 or value > 0xffffff: return "a frame size limit out of range"
        server.maxFrameSize = int(value)
      else: discard
    server.unanswered.addLast ""
  of uint8(ftPushPromise): return "PUSH_PROMISE"
  of uint8(ftPing):
    if id != 0 or f.payload.len != 8: return "bad PING"
    if (f.flags and flagAck) == 0: server.unanswered.addLast f.payload
  of uint8(ftGoAway):
    if id != 0 or f.payload.len < 8: return "bad GOAWAY"
    server.lastProcessed = int(readU32(f.payload, 0) and 0x7fffffff'u32)
  of uint8(ftWindowUpdate):
    if idle or f.payload.len != 4: return "bad WINDOW_UPDATE"
    let n = int(readU32(f.payload, 0) and 0x7fffffff'u32)
    if id == 0:
      if n == 0 or server.sendCredit + n > 0x7fffffff: return "bad WINDOW_UPDATE of the connection"
      server.sendCredit += n
    elif id in server.streamCredit: server.streamCredit[id] += n
  else: discard

proc checkStreams(s: Session) =
  let c = s.c
  if c.fatal.len > 0: return
  doAssert c.connRecvWindow >= 0 and c.connRecvWindow + c.connRecvPending == connWindow,
    "credit of the connection leaked"
  for id, st in c.streams:
    if st.reset: continue
    let cap = if st.bodyCap >= 0: st.bodyCap else: bodyCap
    if cap > 0:
      doAssert (if st.encoded: st.resp.body.len <= wireCap(cap) else: st.bodyTotal <= cap),
        "a body over its cap"
    if st.ended: continue
    doAssert st.resp.trailers.len == 0, "trailers without an end"
    let held = if st.sinkMode: st.resp.body.len else: 0    # until the sink has taken it
    doAssert st.recvWindow >= 0 and st.recvWindow + st.recvPending + held == streamWindow,
      "credit of a stream leaked"

proc checkServer(s: Session) =
  ## What navi made of the bytes, against the books of the server.
  let c = s.c
  if c.fatal.len > 0: return
  doAssert s.server.mustFail.len == 0, "navi goes on after " & s.server.mustFail
  doAssert s.server.unanswered.len == 0, "no answer to a PING or SETTINGS"
  doAssert s.server.recvCredit == c.connRecvWindow, "the server has other credit than navi thinks"
  if s.server.openBlock == 0:
    doAssert s.server.table.dyn == c.dec.dyn, "the HPACK table is out of step"
  for id in c.streams.keys:
    doAssert not c.streamUnprocessed(id) or int(id) > s.server.lastProcessed or
      id in s.server.refused, "a request that may have been processed is called safe to repeat"

proc receive(s: var Session, wire: string) =
  var answer = ""
  template take(piece: string) =
    answer.add s.c.receive(piece)
    for id, st in s.c.streams:
      if st.ended:
        let now = (st.bodyTotal, st.resp.headers.len + st.resp.trailers.len, st.reset)
        doAssert s.settled.mgetOrPut(id, now) == now, "a response changes after its end"
  if s.split:
    for piece in wire.slices(s.seed): take(piece)
  else:
    take(wire)
    s.server.decoder.feed(wire)
    var f: Frame
    while s.server.mustFail.len == 0 and s.server.decoder.next(f):
      s.server.mustFail = s.server.connectionError(f, s.c.nextId)
  s.sent(answer)
  if not s.split: s.checkServer()

proc spend(s: var Session, n: int): int =
  result = min(n, s.bulk)
  s.bulk -= result

proc open(s: var Session, how: int) =
  let c = s.c
  if c.streams.len >= 8 or not c.canReuse: return
  let id = if (how and 1) != 0: c.openTunnelStream() else: c.openStream()
  if (how and 8) != 0: c.setStreamMaxBody(id, 0)
  s.ids.add id
  s.server.streamCredit[id] = s.server.initialWindow
  var head = request
  if (how and 2) != 0: head[0][1] = "HEAD"
  s.sent(c.encodeRequestHead(id, head, endStream = (how and 4) == 0))

proc upload(s: var Session, id: uint32, n: int) =
  let c = s.c
  if id notin c.streams or c.streams[id].sendClosed: return
  let n = s.spend(n)
  let pos = s.staged.getOrDefault(id)
  var data = newStringOfCap(n)
  while data.len < n:
    let first = tapeAt(id, pos + data.len)
    data.add tape.substr(first, first + min(n - data.len, 64 * 1024) - 1)
  s.staged[id] = pos + n
  c.stage(id, data)

proc release(s: var Session, limit = high(int)) =
  var data = ""
  if s.c.fatal.len == 0: s.c.release(data, limit)
  s.sent(data)

proc take(s: var Session, id: uint32, r: H2Response) =
  doAssert r.body.allCharsInSet({mark(id)}), "bytes of another stream, or padding, in a body"
  s.results.add r

proc headerBlock(cur: var Cursor): string =
  ## One that decodes, whether or not it makes a valid response.
  const statuses = ["200", "103", "204", "304", "500", "99", "2x0", "100"]
  let what = cur.nextByte
  var fields: seq[HeaderPair]
  if (what and 8) == 0: fields.add (":status", statuses[what and 7])     # else trailers
  if (what and 16) != 0: fields.add ("content-length", $(cur.nextByte * 16))
  if (what and 32) != 0: fields.add (cur.nextBytes(cur.nextByte and 15),
                                     cur.nextBytes(cur.nextByte and 31))
  if (what and 64) != 0: fields.add ("content-encoding", "gzip")
  result = HpackEncoder().encode(fields)
  if (what and 128) != 0:                    # into the dynamic table: navi's encoder never does
    result.add "\x40\x03x-d\x01" & char(ord('a') + (cur.nextByte and 15))

proc largeBlock(id: uint32, which: int): string =
  ## A header block over one of navi's limits. Few fields in many bytes, or the other way
  ## round: to decode much of both would take long.
  let headerBlock = case which mod 3
    of 0: repeat('\x90', 5000)               # the decoded list: an indexed field in each byte
    of 1: HpackEncoder().encode(@[("x", repeat('~', maxHeaderListBytes))])     # the block
    else: repeat('\x90', maxHeaderWire)      # its frames; it would decode, or that would hide it
  result = encodeHeaders(id, "", endStream = false, endHeaders = false)
  for first in countup(0, headerBlock.high, defaultMaxFrameSize):
    let fragment = headerBlock.substr(first, first + defaultMaxFrameSize - 1)
    result.add encodeContinuation(id, fragment,
                                  endHeaders = first + fragment.len == headerBlock.len)

proc runScript(input: string, split: bool): Session =
  result = Session(c: initH2Conn(bodyCap, streamWindow, connWindow), split: split,
                   seed: splitSeed(input), bulk: bulkBudget,
                   server: Server(sendCredit: 65535, initialWindow: 65535, maxFrameSize: 16384,
                                  recvCredit: connWindow, lastProcessed: high(int),
                                  table: initHpackDecoder()))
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
    if (op and 15) >= 10 and wire.len > 0:     # the client acts: first what has arrived
      s.receive(wire)
      wire = ""
    case op and 15
    of 0, 1:                                   # any frame at all
      let typ = uint8(cur.nextByte mod 12)
      let flags = uint8(cur.nextByte)
      var payload = cur.nextBytes(cur.nextByte)
      if typ == uint8(ftData): payload = payload.marked(id, flags)
      wire.add encodeFrame(typ, flags, id, payload)
    of 2, 3:
      wire.add encodeHeaders(id, cur.headerBlock, endStream = (op and 16) != 0,
                             endHeaders = (op and 32) == 0)
    of 4, 5:                                   # DATA, more than a short input could hold
      let flags = uint8(cur.nextByte) and (flagEndStream or flagPadded)
      let payload = char(cur.nextByte) & newString(s.spend(cur.nextByte * 64))
      wire.add encodeFrame(ftData, flags, id, payload.marked(id, flags))
    of 6: wire.add encodeWindowUpdate(id, uint32(cur.nextByte) shl (cur.nextByte and 31))
    of 7:
      wire.add encodeSettings([(uint16(cur.nextByte mod 10),
                                uint32(cur.nextByte) shl (cur.nextByte and 31))])
    of 8: wire.add encodeRstStream(id, uint32(cur.nextByte and 15))
    of 9:
      case op shr 4
      of 9: wire.add cur.nextBytes(cur.nextByte)     # bytes that need not be frames
      of 10:
        if s.spend(maxHeaderWire) == maxHeaderWire:
          wire.add largeBlock(id, cur.nextByte)
      of 11: wire.add encodePing(align($cur.nextByte, 8))
      else: wire.add encodeGoAway(id, uint32(cur.nextByte and 1))
    of 10: s.open(op shr 4)
    of 11: s.upload(id, cur.nextByte * 300)    # up to more than the first window
    of 12: c.stageEnd(id, if (op and 16) != 0: @[("x-t", "1")] else: @[])
    of 13: s.release(1 + cur.nextByte * 128)
    of 14:
      let body = c.takeBody(id)
      if id in c.streams and c.streams[id].sinkMode: s.sent(c.ackRecv(id, body.len))
      s.take(id, H2Response(body: body))
    else: s.sent(c.resetStream(id))
    s.checkStreams()
  s.receive(wire)
  s.checkStreams()
  s.release()
  if c.fatal.len == 0 and not split:
    for id, st in c.streams:
      if st.ended: continue
      if st.sendOff < st.sendBuf.len:
        doAssert s.server.sendCredit <= 0 or s.server.streamCredit[id] <= 0,
          "an upload stalls with credit left"
      else: doAssert st.sendClosed == (id in s.server.closed), "the end of an upload is missing"
  for id in s.ids:
    if id in c.streams:
      s.results.add H2Response(status: ord(c.streamReset(id)) * 4 + ord(c.streamDone(id)) * 2 +
                               ord(c.streamUnprocessed(id)))
      s.take(id, c.takeResponse(id))
  # The canary: the connection is fine, says navi, and no frame or header block is open.
  if c.canReuse and c.contHeaderStream == 0 and c.frames.remaining == 0 and c.sawFirstFrame:
    let id = c.openStream()
    s.server.streamCredit[id] = s.server.initialWindow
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
  doAssert whole.outgoing == pieces.outgoing, "the split changes what navi sends"
  doAssert whole.results == pieces.results, "the split changes a response"
