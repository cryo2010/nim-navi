## Fuzz target: the HTTP/2 multiplexer of asyncdispatch, over a local socket.
##
## `h2raw` has the protocol. This is about the bookkeeping around it: the input is a script
## of what a hostile server sends, between what several callers do at once (buffered
## requests, downloads, uploads from a producer, tunnels, cancels, closing). Whatever
## happens:
##
## - every call ends once the server has closed, with an answer or a documented error
## - a body is exactly what the server sent on that stream, and within its cap; what a caller
##   got before an error is the beginning of that
## - a good response to a request is not turned into an error
## - a request that says it was not processed was not, as it may be sent again
## - what goes out is well-formed: no DATA on a stream that is over, each upload in order, and
##   ended only if it is whole; each request once, and no more at a time than the server allows
## - a server that falls silent holds nobody up, if there is a read limit or a keepalive
## - nothing stays registered in the mux, and no descriptor open; a retired connection closes
##   with its last stream
## - unless the connection has failed, a new request on it still works, and every PING and
##   SETTINGS is answered
import std/[asyncdispatch, deques, importutils, monotimes, strutils, tables, times]
import navi/backend/asyncdispatch as be
import navi/backend/h2mux {.all.}
import navi/backend/api
import navi/core/[cancel, request, response]
from navi/core/headers import contentEncoding, wireCap
import navi/proto/h2/[conn, frame, hpack]
include ./fuzzlib

proc pattern(seed, len: int): string =
  ## Bytes that tell where they belong, for a body.
  result = newString(len)
  for i in 0 ..< len: result[i] = char((seed * 37 + i + i shr 8) and 0xff)

proc addFrame(wire: var string, cur: var Cursor, op: int, id: uint32) =
  ## Add what the operation `op` stands for, 0 to 9 in its low four bits, to `wire`: a frame
  ## for the stream `id`, well-formed or not, whose details come from `cur`.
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
    let first = char(cur.nextByte)
    wire.add encodeFrame(ftData, flags, id, first & pattern(cur.pos, cur.nextByte * 64))
  of 6: wire.add encodeWindowUpdate(id, uint32(cur.nextByte) shl (cur.nextByte and 31))
  of 7:
    wire.add encodeSettings([(uint16(cur.nextByte mod 10),
                              uint32(cur.nextByte) shl (cur.nextByte and 31))])
  of 8: wire.add encodeRstStream(id, uint32(cur.nextByte and 15))
  of 9:                                      # bytes that need not be frames
    if (op and 0xf0) == 0x90: wire.add cur.nextBytes(cur.nextByte)
    else: wire.add encodeGoAway(id, uint32(cur.nextByte and 1))
  else: discard
import ./localpeer

privateAccess(H2Mux)
privateAccess(H2Stream)
privateAccess(H2Conn)
privateAccess(typeof(H2Conn().streams.getOrDefault(0)[]))

const patience = initDuration(seconds = 8)
  ## For what takes no time at all, however busy the machine is. Below libFuzzer's
  ## -timeout, so that the message says what did not end.

type
  ProducerError = object of CatchableError      ## the caller's own

  Served = object
    ## What the server has sent on a stream.
    data: string
    whole: int                   ## its length at the END_STREAM, or -1
    refused, reset: bool
    good: bool                   ## a plain 200 and its body, and nothing else so far

  Asked = object
    ## What has arrived of a request.
    call: int
    len: int
    ended, reset: bool

  Call = ref object
    n: int
    abort: CancelToken
    fut: Future[void]
    error: ref CatchableError
    answered: bool               ## with a whole response, whose body is `body`
    bodiless: bool               ## ... which cannot have one
    decoded: bool                ## `body` may not be what was sent
    cap: int                     ## the most that `body` may have, or 0
    encoded: bool                ## the response has a Content-Encoding
    tunnel: bool
    body: string
    size: int                    ## of the upload, as far as the producer has given it
    produced: bool               ## it comes from a producer
    last: bool                   ## ... which has nothing more to give
    broken: bool                 ## the producer fails
    pull: Future[string]         ## ... is waited for
    reads: int                   ## how many chunks the caller may still read
    mayRead: Future[void]        ## ... and there it waits for more

  Session = object
    peer: Peer
    mux: H2Mux
    calls: seq[Call]
    deaf: bool                   ## the server does not read
    inbox: string                ## of the server, from the first incomplete frame on
    greeted: bool
    hpack: HpackDecoder
    headerBlock: string
    headerEnds: bool             ## ... with END_STREAM
    asked: Table[uint32, Asked]
    served: Table[uint32, Served]
    outbox: string               ## what the server has sent, as `inbox`
    openBlock: uint32            ## the stream of a header block that it has not ended
    total: int                   ## ... how much
    settled: bool                ## it began with SETTINGS, as it must
    goAway: uint32               ## the lowest last stream id that it gave
    hungUp, closed, retired: bool      ## the server has stopped sending; the client has
                                 ## closed the connection, or does not want it any more
    clock, abrupt: bool          ## there are short time limits; the server closed at once
    limits: Deque[int]           ## MAX_CONCURRENT_STREAMS of each SETTINGS not yet
                                 ## acknowledged, or -1
    limit: int                   ## the one in force
    pings: Deque[string]         ## those not yet answered
    cap: int                     ## the cap of the connection

# --- the server ----------------------------------------------------------

iterator frames(buf: var string): Frame =
  ## The complete frames in `buf`, which are taken out of it.
  var at = 0
  while buf.len - at >= 9:
    let len = (buf[at].ord shl 16) or (buf[at + 1].ord shl 8) or buf[at + 2].ord
    if buf.len - at - 9 < len: break
    yield Frame(typ: uint8(buf[at + 3]), flags: uint8(buf[at + 4]),
                streamId: readU32(buf, at + 5) and 0x7fffffff'u32,
                payload: buf.substr(at + 9, at + 8 + len))
    at += 9 + len
  buf = buf.substr(at)

proc body(f: Frame): string =
  ## The payload of DATA or HEADERS without the padding.
  result = f.payload
  if (f.flags and flagPadded) != 0:
    if result.len == 0 or result[0].ord >= result.len: return ""
    result = result.substr(1, result.high - result[0].ord)

let goodHead = HpackEncoder().encode(@[(":status", "200")])

proc noteEnd(s: var Session, id: uint32) =
  ## The request on the stream `id` is complete, says navi.
  s.asked[id].ended = true
  let (n, len) = (s.asked[id].call, s.asked[id].len)
  if n in 0 .. s.calls.high:
    let c = s.calls[n]
    doAssert len == c.size and (c.last or not c.produced),
      "an upload of " & $c.size & " bytes ends at " & $len

proc noteRequest(s: var Session, f: Frame) =
  ## Check a frame from navi, as a strict server would.
  let id = f.streamId
  template known(): untyped = s.asked[id]
  case f.typ
  of uint8(ftHeaders), uint8(ftContinuation):
    s.headerBlock.add f.payload
    if f.typ == uint8(ftHeaders): s.headerEnds = (f.flags and flagEndStream) != 0
    if (f.flags and flagEndHeaders) == 0: return
    let fields = s.hpack.decode(move s.headerBlock)
    s.headerBlock = ""
    if id in s.asked and known.call >= 0:
      doAssert not known.reset and not known.ended, "trailers on a stream that is over"
      doAssert s.headerEnds, "trailers are not the end"
    else:
      var call = -1
      for (name, value) in fields:
        if name == ":path": call = parseInt(value.substr(1))
      doAssert call >= 0, "a request without a path"
      var running = 0
      for other, asked in s.asked:
        doAssert asked.call != call, "a request is sent twice"
        let served = s.served.getOrDefault(other, Served(whole: -1))
        if not (asked.reset or served.reset or asked.ended and served.whole >= 0): inc running
      doAssert running < s.limit, "more requests at a time than the server allows"
      s.asked[id] = Asked(call: call)
    if s.headerEnds: s.noteEnd(id)
  of uint8(ftData):
    doAssert id in s.asked, "DATA on a stream that is not open"
    doAssert not known.ended and not known.reset, "DATA on a stream that is over"
    for i, c in f.payload:
      doAssert c == char((known.call * 37 + known.len + i) and 0xff), "an upload is garbled"
    known.len += f.payload.len
    if (f.flags and flagEndStream) != 0: s.noteEnd(id)
  of uint8(ftRstStream):
    doAssert id in s.asked, "RST_STREAM on a stream that was never open"
    known.reset = true
  of uint8(ftSettings):
    if (f.flags and flagAck) != 0:
      doAssert s.limits.len > 0, "an answer to no SETTINGS"
      let limit = s.limits.popFirst()
      if limit >= 0: s.limit = limit
  of uint8(ftPing):
    if (f.flags and flagAck) != 0:
      doAssert s.pings.len > 0 and s.pings.popFirst() == f.payload, "an answer to no PING"
  else: discard

proc hear(s: var Session) =
  s.inbox.add s.peer.hear()
  if not s.greeted:
    if s.inbox.len < connectionPreface.len: return
    doAssert s.inbox.substr(0, connectionPreface.high) == connectionPreface
    s.inbox = s.inbox.substr(connectionPreface.len)
    s.greeted = true
  for f in s.inbox.frames: s.noteRequest(f)

proc say(s: var Session, wire: string) =
  if s.hungUp: return                          # the client never gets it
  s.peer.say(wire)
  s.total += wire.len
  s.outbox.add wire
  for f in s.outbox.frames:
    let id = f.streamId
    if not s.settled:
      s.settled = f.typ == uint8(ftSettings) and (f.flags and flagAck) == 0
    if f.typ in [uint8(ftHeaders), uint8(ftContinuation)]:
      s.openBlock = if (f.flags and flagEndHeaders) != 0: 0'u32 else: id
    template stream(): untyped = s.served.mgetOrPut(id, Served(whole: -1))
    if id != 0:
      let first = id notin s.served
      let plain = (f.flags and not flagEndStream) == 0 and f.typ == uint8(ftData)
      stream.good = stream.whole < 0 and
        (if first: f.typ == uint8(ftHeaders) and f.payload == goodHead and
                   (f.flags and not flagEndStream) == flagEndHeaders
         else: stream.good and plain)
    case f.typ
    of uint8(ftData):
      stream.data.add f.body
      if (f.flags and flagEndStream) != 0 and stream.whole < 0: stream.whole = stream.data.len
    of uint8(ftHeaders):
      if (f.flags and flagEndStream) != 0 and stream.whole < 0: stream.whole = stream.data.len
    of uint8(ftSettings):
      if (f.flags and flagAck) == 0:
        var limit = -1
        for at in countup(0, f.payload.len - 6, 6):
          if f.payload[at].ord * 256 + f.payload[at + 1].ord == settingsMaxConcurrentStreams.int:
            limit = readU32(f.payload, at + 2).int
        s.limits.addLast limit
    of uint8(ftPing):
      if (f.flags and flagAck) == 0: s.pings.addLast f.payload
    of uint8(ftRstStream):
      stream.reset = true
      if f.payload.len == 4 and readU32(f.payload, 0) == errRefusedStream:
        stream.refused = true
    of uint8(ftGoAway):
      if f.payload.len >= 8:
        s.goAway = min(s.goAway, readU32(f.payload, 0) and 0x7fffffff'u32)
    else: discard

proc turn(s: var Session, ms = 0) =
  ## One turn of the event loop, and of the server.
  if not s.peer.closed:
    s.peer.flush()
    if not s.deaf: s.hear()
  if hasPendingOperations(): poll(ms)
  if s.mux != nil and s.mux.h2.goneAway:       # no need to wait for the server to close
    for id in s.mux.streams.keys:
      doAssert not s.mux.h2.streamDisowned(id), "a request that a GOAWAY left out goes on"

proc turns(s: var Session) =
  for _ in 1 .. 4: s.turn()

template until(s: var Session, what: string, cond: untyped) =
  ## Wait for what has to come now, whatever the input is.
  let ends = getMonoTime() + patience
  var looks = 0
  while not cond:
    doAssert getMonoTime() < ends, what
    inc looks
    s.turn(if looks < 50: 0 else: 1)           # mostly it only takes a few turns

# --- the client ----------------------------------------------------------

proc fields(c: Call, verb: string): seq[(string, string)] =
  @[(":method", verb), (":scheme", "http"), (":path", "/" & $c.n), (":authority", "a")]

proc give(c: Call, len: int): string =
  ## The next `len` bytes of the upload of `c`.
  result = newString(len)
  for i in 0 ..< len: result[i] = char((c.n * 37 + c.size + i) and 0xff)
  c.size += len

proc producer(c: Call): be.AsyncBodyProducer =
  ## Gives a chunk when the script says so (`feed`).
  c.produced = true
  result = proc(): Future[string] =
    result = newFuture[string]("fuzz.pull")
    if c.broken: result.fail(newException(ProducerError, "no more"))
    elif c.last: result.complete("")
    else: c.pull = result

proc feed(c: Call, len: int) =
  ## Answer the producer that is waiting, with `len` bytes, or the end of the body if 0.
  if len == 0: c.last = true
  if c.pull != nil and not c.pull.finished:
    let pull = c.pull
    c.pull = nil
    pull.complete(if len == 0: "" else: c.give(len))

proc readOn(c: Call, chunks: int) =
  c.reads += chunks
  if c.mayRead != nil and not c.mayRead.finished:
    let go = c.mayRead
    c.mayRead = nil
    go.complete()

proc readBody(s: ptr Session, c: Call, st: H2Stream, verb = "") {.async.} =
  c.bodiless = verb == "HEAD" or st.respSnapshot.status in [204, 304]
  c.encoded = not c.decoded and st.respSnapshot.headers.contentEncoding.len > 0
  while true:
    while c.reads == 0:
      c.mayRead = newFuture[void]("fuzz.mayRead")
      await c.mayRead
    dec c.reads
    let chunk = await s.mux.readChunk(st)
    if chunk.len == 0: break
    c.body.add chunk

proc run(s: ptr Session, c: Call, kind, how: int) {.async.} =
  let mux = s.mux
  let verb = if (how and 1) != 0: "POST" elif (how and 2) != 0: "HEAD" else: "GET"
  let size = if (how and 1) != 0: (how shr 4) * 2500 else: 0
  let trailers = if (how and 4) != 0: @[("x-t", "1")] else: @[]
  let cap = if (how and 8) != 0: 3000 else: -1
  c.cap = if cap >= 0: cap else: s.cap
  case kind
  of 0:                                        # a buffered request
    let r = await mux.request(c.fields(verb), c.give(size), trailers = trailers, cap = cap,
                              abort = c.abort)
    c.bodiless = verb == "HEAD" or r.status in [204, 304]
    c.encoded = r.headers.contentEncoding.len > 0
    c.body = move r.body
    c.answered = true
  of 1:                                        # one whose response may be of no interest
    var dropped = false
    let r = await mux.request(c.fields(verb), c.give(size), cap = cap, abort = c.abort,
      superseded = proc(head: H2Response): bool {.gcsafe, raises: [].} =
        dropped = head.status >= 300
        dropped)
    if not dropped:
      c.bodiless = verb == "HEAD" or r.status == 204
      c.encoded = r.headers.contentEncoding.len > 0
      c.body = move r.body
      c.answered = true
  of 2:                                        # an upload, buffered response
    let r = await mux.request(c.fields("POST"), "", trailers = trailers,
                              asyncStream = c.producer, cap = cap, abort = c.abort)
    c.bodiless = r.status in [204, 304]
    c.encoded = r.headers.contentEncoding.len > 0
    c.body = move r.body
    c.answered = true
  of 3:                                        # a download
    let st = await mux.sendAndReadHeaders(c.fields(verb), c.give(size), cap = cap,
                                          abort = c.abort)
    c.decoded = (how and 16) != 0
    if c.decoded: st.decode(true)
    try:
      await s.readBody(c, st, verb)
      c.answered = (how and 16) == 0
    finally: mux.dropStream(st)
  of 4:                                        # both at a time
    let st = mux.openRequest(c.fields("POST"), "", produced = true, cap = cap)
    let up = mux.uploadBody(st, c.producer,
      proc(): seq[(string, string)] {.gcsafe, raises: [CatchableError].} = trailers)
    try:
      await mux.awaitHeaders(st, c.abort)
      await s.readBody(c, st)
      c.answered = true
    finally:
      mux.dropStream(st)
      await up
  else:                                        # a tunnel
    c.cap = s.cap
    c.tunnel = true
    let st = await mux.openConnect(c.fields("CONNECT") & @[(":protocol", "websocket")])
    let first = mux.tunnelSend(st, c.give(how * 20))
    let second = mux.tunnelSend(st, c.give(how))
    try:
      await s.readBody(c, st)
      c.answered = true
    finally:
      try:
        await first
        await second
        await mux.tunnelClose(st)
      finally: mux.dropStream(st)

proc start(s: var Session, kind, how: int) =
  if s.calls.len >= 12: return
  let c = Call(n: s.calls.len, abort: newCancelToken())
  s.calls.add c
  let session = addr s                         # (`s` outlives all that runs)
  proc tracked() {.async.} =
    try: await session.run(c, kind, how)
    except CatchableError as e: c.error = e
  c.fut = tracked()

proc check(s: Session, c: Call) =
  ## What became of `c` has to agree with what the server has seen and sent.
  var id = 0'u32
  for stream, asked in s.asked:
    if asked.call == c.n: id = stream
  let served = s.served.getOrDefault(id, Served(whole: -1))
  let e = c.error
  # (An encoded body is not decoded here, and then the cap is that on what it takes up.)
  if c.cap > 0: doAssert c.body.len <= (if c.encoded: wireCap(c.cap) else: c.cap), "more than the cap"
  if id != 0 and not c.decoded:
    doAssert served.data.startsWith(c.body), "call " & $c.n & " got bytes that were not sent"
  if e != nil and served.good and served.whole in 0 .. 16_000 and id <= s.goAway and
     not (c.tunnel or c.broken or c.abort.cancelled or s.clock or s.abrupt or s.closed) and
     s.mux.h2.connError.len == 0:
    doAssert e of ResponseTooLargeError and c.cap > 0 and served.whole > c.cap,
      "a good response fails: " & e.msg
  if e == nil:
    if c.answered:
      doAssert id != 0 or s.deaf, "an answer to a request that was never sent"
      if c.bodiless: doAssert c.body.len == 0, "a body that cannot be"
      elif id != 0:
        doAssert served.whole >= 0 and c.body == served.data.substr(0, served.whole - 1),
          "call " & $c.n & " got " & $c.body.len & " bytes, not " & $served.whole
    return
  if e of UnprocessedError:
    doAssert id == 0 or served.refused or id > s.goAway,
      "a request that the server may have processed is said not to be: " & e.msg
  doAssert e of IOError or e of UnprocessedError or e of ResponseTooLargeError or
    e of HeaderTooLargeError or e of response.TimeoutError or e of ProtocolError or
    e of RequestCancelledError and c.abort.cancelled or e of ProducerError and c.broken or
    e.name == "ValueError",                     # a body that cannot be decoded
    "undocumented " & $e.name & ": " & e.msg

proc checkMux(s: Session) =
  ## For when all calls have ended.
  let mux = s.mux
  doAssert mux.streams.len == 0, "a stream stays registered"
  doAssert mux.waiting.len == mux.givenUp, "a request stays in line"
  doAssert mux.activeStreams == 0
  if mux.h2.connError.len == 0 and mux.alive:
    doAssert mux.h2.streams.len == 0, "the protocol keeps a stream that is over"

proc checkCredit(s: Session) =
  ## A download whose reader has taken all there was has its whole window again, or the
  ## server would have to stop one day.
  let h2 = s.mux.h2
  if h2.connError.len > 0: return
  for id, st in s.mux.streams:
    if st.sink and st.headersIn and st.chunks.len == 0 and st.unacked == 0:
      let inner = h2.streams[id]
      doAssert inner.recvWindow + inner.recvPending == h2.streamWindow, "credit is lost"

proc inStep(s: Session): bool =
  ## Whether the server can go on sending frames that make sense.
  s.settled and s.outbox.len == 0 and s.openBlock == 0 and s.mux.h2.connError.len == 0

proc canary(s: var Session) =
  ## The connection is fine, says navi, and no frame or header block is open. (`h2raw` has
  ## the books that say what has to fail a connection, and what must not.)
  s.deaf = false
  s.turns()
  if not s.inStep: return
  if s.goAway != high(uint32) or s.hungUp or s.closed or s.retired: return
  # navi can only tell once it has read all there is, which may take many turns. It answers
  # in order, so the answer to one more PING says when.
  s.say(encodePing("the last"))
  s.until("a PING is not answered", s.pings.len == 0 or s.mux.h2.connError.len > 0)
  if not s.inStep: return
  doAssert s.mux.canReuse, "a connection that is fine takes no more requests"
  s.say(encodeSettings([(settingsMaxConcurrentStreams, 1000'u32)]))
  let c = Call(n: 999, abort: newCancelToken())
  let mux = s.mux
  proc ask() {.async.} =
    let r = await mux.request(c.fields("GET"), "")
    doAssert r.status == 200
    c.body = move r.body
  c.fut = ask()
  var id = 0'u32
  s.until("the next request is not sent"):
    for stream, asked in s.asked:
      if asked.call == c.n and asked.ended: id = stream
    id != 0 or c.fut.finished
  doAssert id != 0, "the next request fails: " & (if c.fut.failed: c.fut.error.msg else: "")
  s.say(encodeHeaders(id, HpackEncoder().encode(@[(":status", "200")]), endStream = false,
                      endHeaders = true) & encodeData(id, "canary", endStream = true))
  s.until("the next response does not come", c.fut.finished)
  doAssert not c.fut.failed, "the next request fails: " & c.fut.error.msg
  doAssert c.body == "canary", "the next response is wrong"
  s.until("a PING or SETTINGS is not answered", s.pings.len == 0 and s.limits.len == 0)

proc refuseAll(s: var Session) =
  ## Reset every stream that is still open.
  var wire = ""
  for id, asked in s.asked:
    let served = s.served.getOrDefault(id, Served(whole: -1))
    if not (asked.reset or served.reset or asked.ended and served.whole >= 0):
      wire.add encodeRstStream(id, 8)
  s.say(wire)

proc finish(s: var Session, how: int) =
  let last = how and 7
  # Now and then the server does nothing at all, and the client has to help itself.
  let silent = s.clock and (how and 16) != 0
  let refuses = not silent and last == 7 and s.inStep and not (s.hungUp or s.closed)
  if silent: discard
  elif refuses:
    s.mux.retire()
    s.deaf = false
  else:
    case last
    of 0, 1, 7: s.peer.endSending()           # the server closes, and goes on to read
    of 2, 3:                                  # ... or not
      s.peer.close()
      s.abrupt = true
    of 4, 5:
      s.closed = true
      asyncCheck s.mux.close(clientClosed = last == 5)
    else:
      if not s.hungUp: s.peer.say(newString(9 + 40))       # not a frame that can come now
      s.turns()
      s.peer.endSending()
    if (how and 8) == 0: s.deaf = false
  for c in s.calls:                            # the callers read on now. A producer that has
    c.reads = high(int32).int                  # nothing to give must not hold anyone up
    c.readOn(0)
    if silent: c.feed(0)                       # ... but only the server is waited for here
  for c in s.calls:
    s.until("call " & $c.n & " does not end"):
      if refuses and not c.fut.finished: s.refuseAll()
      c.fut.finished
  if refuses: s.until("a retired connection stays open", s.peer.ended)

fuzzMain:
  var cur = Cursor(data: input)
  discard getGlobalDispatcher()                # which has descriptors of its own
  let before = openDescriptors()
  let options = cur.nextByte
  let ending = cur.nextByte
  var s = Session(hpack: initHpackDecoder(), goAway: high(uint32), limit: high(int),
                  cap: if (options and 1) != 0: 3000 else: 0)
  # A short read limit, a keepalive, or both. One would hide that the other does not work.
  let limits = (options shr 4) + 1
  let clock = limits <= 3
  let readMs = if clock and (limits and 1) != 0: 3 else: 0
  let keepAliveMs = if clock and (limits and 2) != 0: 2 else: 0
  s.clock = clock
  var naps = 0
  block:
    let connecting = be.connect("a", 80, false, TlsConfig(),
      ProxyTarget(kind: pkUnix, host: socketPath), readMs = readMs)
    s.peer = acceptPeer()
    doAssert s.peer != nil
    s.until("the client does not connect", connecting.finished)
    let opening = newH2Mux(connecting.read, s.cap, decompress = false, keepAliveMs,
                           if (options and 2) != 0: 16_384 else: 0,
                           if (options and 4) != 0: 65_535 else: 0)
    s.until("the mux does not open", opening.finished)
    s.mux = opening.read
  if (options and 8) == 0:
    s.say(encodeSettings([(settingsEnableConnectProtocol, 1'u32)]))
    s.turns()
  var wire = ""
  while not cur.done and s.total + wire.len < 1_000_000:     # more would take too long
    let op = cur.nextByte
    if (op and 15) >= 10:                      # the client acts: first what has arrived
      s.say(wire)
      wire = ""
      s.turns()
    template call(): Call = s.calls[(op shr 4) mod s.calls.len]
    case op and 15
    of 0 .. 9:
      # Mostly a stream that the client has opened: a frame on any other that it does not
      # know ends the connection, and with it all that could go wrong.
      let pick = cur.nextByte
      let id = if pick < 224 and s.asked.len > 0: uint32(2 * (pick mod s.asked.len) + 1)
               else: uint32(pick mod 20)
      wire.addFrame(cur, op, id)
      continue
    of 10, 11: s.start((op shr 4) mod 6, cur.nextByte)
    of 12:
      if s.calls.len > 0: call.feed(cur.nextByte * 64)
    of 13:
      if s.calls.len > 0: call.readOn(1 + cur.nextByte)
    of 14:
      if s.calls.len > 0:
        if (cur.nextByte and 3) == 0: call.broken = true
        else: call.abort.cancel()
    else:
      case op shr 4
      of 0, 1, 2: s.deaf = not s.deaf
      of 3:
        s.retired = true
        s.mux.retire()
      of 4:
        s.closed = true
        asyncCheck s.mux.close()
      of 5:
        s.hungUp = true
        s.peer.endSending()
      else:
        if clock and naps < 3:
          inc naps
          waitFor sleepAsync(3)
    s.turns()
  s.say(wire)
  s.turns()
  s.checkCredit()
  if not clock: s.canary()
  s.finish(ending)
  s.checkMux()
  let closing = s.mux.close()
  s.until("the mux does not close", closing.finished and s.mux.closed)
  s.checkMux()
  s.until("the pump does not stop", s.mux.sends.len == 0)
  for c in s.calls: s.check(c)
  s.peer.close()
  s.until("a descriptor stays open", openDescriptors() == before)
