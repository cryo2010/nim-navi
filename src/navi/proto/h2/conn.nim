## Sans-io HTTP/2 client connection (RFC 9113).
##
## A persistent, multi-stream connection with no I/O. HPACK encode/decode
## contexts, the frame decoder, and settings are connection-wide and survive
## across requests, so the connection can be reused (and, with an async driver,
## multiplex concurrent streams). The caller:
##
##   1. sends `preamble()` once on a new connection
##   2. per request: `id = openStream()`, send `encodeRequest(id, ...)`
##   3. feeds received bytes into `feed(...)` (returns the bytes to send)
##      until `streamDone(id)`, then `takeResponse(id)`
##
## Send-side flow control is honored: outbound DATA frames respect the stream and
## connection send windows and pause for a WINDOW_UPDATE; the full control-frame
## set is handled.
##
## `feed` and `queueSend` suit a driver that writes what they return before it calls
## anything else. One that cannot (the async mux) uses the two halves of each: `receive`
## and `stage` only change the state, and `release` frames request DATA, so that nothing
## is framed before it can be written.

import std/[deques, strutils, tables]
import ./frame, ./hpack
from ../../core/headers import maxHeaderListBytes,   # the cross-protocol header cap
                               connectionFields, contentEncoding, wireCap

type
  H2Response* = object
    status*: int
    headers*: seq[(string, string)]
    trailers*: seq[(string, string)]   ## fields from a trailing HEADERS block (RFC 9113 8.1)
    body*: string

  Stream = ref object
    resp: H2Response
    ended: bool
    reset: bool
    refused: bool         ## RST_STREAM(REFUSED_STREAM) before anything else: the server
                          ## did not process it
    resetByPeer: bool     ## `reset`, by a RST_STREAM of the peer's
    tooLarge: bool        ## response body exceeded maxBodyBytes (we RST'd it)
    fieldsTooLarge: bool  ## a header or trailer section was over a limit (we RST'd it)
    sawFinal: bool        ## the final (non-1xx) response HEADERS block has arrived
    began: bool           ## anything of a response has arrived, a 1xx interim say, so the
                          ## peer demonstrably took up the request even before `sawFinal`
    encoded: bool         ## with a Content-Encoding: `bodyCap` is then for the decoded
                          ## body, which the caller sees to
    contentLength: int    ## as declared by the final response, or -1
    recvPending: int      ## received bytes not yet acked with a WINDOW_UPDATE
    recvWindow: int       ## receive window still granted to the peer for this stream;
                          ## debited by each DATA payload, credited by each WINDOW_UPDATE.
                          ## Going negative means the peer overran the window (RFC 9113
                          ## 6.9.1) -> RST_STREAM(FLOW_CONTROL_ERROR)
    bodyTotal: int        ## total body bytes received (for the size cap; `resp.body`
                          ## is drained incrementally by `takeBody`)
    bodyCap: int          ## per-stream override of `H2Conn.maxBodyBytes` (the cap this
                          ## stream's REQUESTER configured), or -1 to inherit the
                          ## connection's. A shared connection outlives the request that
                          ## opened it, `maxResponseBytes` is live configuration a caller
                          ## may change between requests, and the sync client's pooled h2
                          ## connections are shared with an `sse()` stream, which runs
                          ## uncapped (#466) -- so the cap has to be per stream, not per
                          ## connection. `setStreamMaxBody` sets it; see `openStream`.
                          ##
                          ## NOTE the encoding: `-1` inherits, `0` means UNCAPPED, and
                          ## `0` is also `int`'s default. A `Stream` built without
                          ## naming this field would therefore read as "no cap at all"
                          ## rather than "inherit the connection's", so `openStream`
                          ## (the only construction site) sets `-1` explicitly. Keep
                          ## that if another construction site is ever added.
    sinkMode: bool        ## hold the stream receive window until `ackRecv`, so a
                          ## slow sink backpressures the peer (see setSinkMode)
    sendBuf: string       ## request body not yet framed
    sendOff: int          ## bytes of sendBuf already framed
    framed: int           ## request body bytes framed since the stream was opened
    inLine: bool          ## listed in `H2Conn.sendLine` or `endLine`
    sendWindow: int       ## per-stream send window (peer's INITIAL_WINDOW_SIZE)
    sendClosed: bool      ## the request body is complete; END_STREAM may be sent
    trailers: seq[HeaderPair]  ## request trailer fields; when set, END_STREAM rides a
                          ## trailing HEADERS block after the body, not the last DATA
    endSent: bool         ## END_STREAM has already been emitted for this body
    sendAborted: bool     ## `endSent` was set by `closeSendSide` with body still owed:
                          ## the peer finished first and the rest was never sent
    isHead: bool          ## request was HEAD -> a declared content-length has no body

  H2Conn* = ref object
    enc: HpackEncoder
    tableUpdateDue: bool         ## the next header block has to begin with a table size
    dec: HpackDecoder            ## connection-wide (dynamic table is per-direction)
    frames: FrameDecoder
    nextId: uint32
    maxFrameSize: int
    maxBodyBytes: int            ## default cap on a response body; 0 disables
                                 ## (maxResponseBytes). A stream may override it via
                                 ## `setStreamMaxBody` (see `Stream.bodyCap`)
    streams: Table[uint32, Stream]
    sendLine: Deque[uint32]      ## the streams that have DATA staged and room for it in
                                 ## their own window, in the order in which `release`
                                 ## serves them. One that is blocked is not in it: with
                                 ## thousands of those, each look at the line would cost.
    endLine: Deque[uint32]       ## the streams that owe only the end of the body, which
                                 ## takes no window
    touched: seq[uint32]         ## the streams that the last `receive` had frames for
    sawFirstFrame: bool          ## the server's first frame must be SETTINGS (the preface)
    sawSettings: bool            ## the peer's initial (non-ACK) SETTINGS has been processed
    contHeaderStream: uint32     ## while non-zero, a header block is open on this stream and
                                 ## only a CONTINUATION on it may follow (RFC 9113 6.10)
    hdrBuf: string               ## that header block, as far as it has come. It belongs to the
                                 ## connection: HPACK needs it whatever becomes of the stream
    hdrWire: int                 ## the size of its frames
    hdrEndStream: bool           ## its HEADERS frame had END_STREAM
    fatal: string                ## non-empty once a connection error tore the conn down
    goneAway*: bool
    goAwayLastId: uint32
    goAwayErr: uint32            ## GOAWAY error code; NO_ERROR is a graceful shutdown
    connSendWindow: int          ## connection-level send window (shared by streams)
    connRecvPending: int         ## received bytes not yet acked at the connection level
    connRecvWindow: int          ## connection receive window still granted to the peer;
                                 ## debited by every DATA payload, credited by every
                                 ## connection WINDOW_UPDATE. Negative = overrun -> GOAWAY
                                 ## with FLOW_CONTROL_ERROR (RFC 9113 6.9.1)
    streamWindow, connWindow: int  ## the receive windows granted to the peer
    peerInitialWindow: int       ## peer's SETTINGS_INITIAL_WINDOW_SIZE
    maxConcurrent: int           ## peer's SETTINGS_MAX_CONCURRENT_STREAMS
    peerConnectProtocol: bool    ## peer sent SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 8441)

const
  defaultWindow = 65535          ## HTTP/2 default flow-control window (RFC 9113)
  defaultStreamWindow = 8 * 1024 * 1024
    ## Per-stream receive window we advertise (SETTINGS_INITIAL_WINDOW_SIZE), so a
    ## single download is not throttled to the 64 KiB default per round trip.
  defaultConnWindow = defaultWindow + 0x3fff0000
    ## Connection receive window, opened with a WINDOW_UPDATE in the preface so
    ## downloads are not throttled to the 64 KiB default.
  maxReplenish = 4 * 1024 * 1024
    ## Batch flow-control replenishment: emit a WINDOW_UPDATE only when consumed-
    ## but-unacked bytes reach half the window or this, instead of one per DATA frame.
  maxHeaderWire = 8 * maxHeaderListBytes
    ## What the frames of one header block may come to. A section over `maxHeaderListBytes`
    ## costs only its stream, but the block has to be taken in to its end for that, and until
    ## then nothing else can arrive: one with no end is a CONTINUATION flood (CVE-2024-27316),
    ## which fails the connection.

proc initH2Conn*(maxBody = 0, streamWindow = 0, connWindow = 0): H2Conn =
  ## The windows are what the peer may send on a stream and in all before we give
  ## credit back; 0 is the default. A connection starts with 65535 (RFC 9113 6.9.2),
  ## so that is the least `connWindow` can be.
  let streamWindow = if streamWindow > 0: streamWindow else: defaultStreamWindow
  let connWindow = if connWindow > 0: max(connWindow, defaultWindow)
                   else: defaultConnWindow
  H2Conn(dec: initHpackDecoder(), nextId: 1, maxFrameSize: defaultMaxFrameSize,
         maxBodyBytes: maxBody, streams: initTable[uint32, Stream](),
         connSendWindow: defaultWindow, peerInitialWindow: defaultWindow,
         connRecvWindow: connWindow,    # matches `preamble`
         streamWindow: streamWindow, connWindow: connWindow,
         maxConcurrent: int.high)   # RFC 9113: unlimited until the peer says otherwise

proc maxConcurrentStreams*(c: H2Conn): int = c.maxConcurrent
  ## The peer's SETTINGS_MAX_CONCURRENT_STREAMS (int.high if not advertised).

proc peerAllowsConnect*(c: H2Conn): bool = c.peerConnectProtocol
  ## Whether the peer advertised SETTINGS_ENABLE_CONNECT_PROTOCOL=1, permitting
  ## Extended CONNECT (RFC 8441) -- the handshake for WebSocket-over-h2.

proc sawPeerSettings*(c: H2Conn): bool = c.sawSettings
  ## Whether the peer's initial (non-ACK) SETTINGS frame has been processed. A
  ## client can read frames until this is true to learn the peer's capabilities
  ## deterministically -- e.g. `peerAllowsConnect` before an Extended CONNECT --
  ## instead of guessing from an idle socket. SETTINGS is the peer's mandatory
  ## first frame (RFC 9113 3.4), so this flips on the first feed that carries it.

proc preamble*(c: H2Conn): string =
  ## Connection preface, our SETTINGS (server push disabled, the per-stream receive
  ## window), and the WINDOW_UPDATE that opens the connection-level window.
  result = connectionPreface
  result.add encodeSettings({settingsEnablePush: 0'u32,
                             settingsInitialWindowSize: uint32(c.streamWindow),
                             settingsMaxHeaderListSize: uint32(defaultMaxHeaderList)})
  if c.connWindow > defaultWindow:             # an increment of 0 is an error
    result.add encodeWindowUpdate(0, uint32(c.connWindow - defaultWindow))

proc openStream*(c: H2Conn): uint32 =
  result = c.nextId
  c.nextId += 2
  # bodyCap MUST be named here: -1 inherits the connection's maxBodyBytes, while the
  # field's default (0) would mean UNCAPPED and silently drop the connection's cap.
  c.streams[result] = Stream(sendWindow: c.peerInitialWindow, recvWindow: c.streamWindow,
                             bodyCap: -1, contentLength: -1)

proc encodeHeaderFrames(c: H2Conn, streamId: uint32, headers: openArray[HeaderPair],
                        endStream: bool): string =
  ## Encode the header block as a HEADERS frame, splitting it across CONTINUATION
  ## frames when it exceeds the peer's max frame size (RFC 9113 6.2/6.10); a single
  ## oversized HEADERS frame would be a FRAME_SIZE_ERROR.
  let s = c.streams.getOrDefault(streamId)   # remember HEAD: its response's declared
  if s != nil:                               # content-length describes an absent body
    for (k, v) in headers:
      if k == ":method": s.isHead = v == "HEAD"; break
  var headerBlock = ""
  if c.tableUpdateDue:
    headerBlock = tableSizeUpdate(0)         # `HpackEncoder` puts nothing in the table
    c.tableUpdateDue = false
  headerBlock.add c.enc.encode(headers)
  let mfs = c.maxFrameSize
  if headerBlock.len <= mfs:
    result = encodeHeaders(streamId, headerBlock, endStream = endStream,
                           endHeaders = true)
  else:
    result = encodeHeaders(streamId, headerBlock[0 ..< mfs],
                           endStream = endStream, endHeaders = false)
    var i = mfs
    while i < headerBlock.len:
      let n = min(mfs, headerBlock.len - i)
      result.add encodeContinuation(streamId, headerBlock[i ..< i + n],
                                    endHeaders = i + n >= headerBlock.len)
      i += n

proc owes(s: Stream): bool {.inline.} =
  ## Whether anything of the request is still to be framed. Not once the peer has finished
  ## the stream: DATA on a reset stream is an error (RFC 9113 5.1), and after an early
  ## response the rest is not wanted (8.1, see `closeSendSide`).
  not s.endSent and not s.ended and (s.sendOff < s.sendBuf.len or s.sendClosed)

proc flush(c: H2Conn, streamId: uint32, s: Stream, limit: int, outbuf: var string) =
  ## Frame up to `limit` bytes of what is staged, as far as the send windows allow. Once
  ## the body is closed (`sendClosed`) and all framed, end the stream: END_STREAM rides
  ## the final DATA frame, or a trailing HEADERS block if the request carries trailers
  ## (RFC 9113 8.1), or an empty DATA frame if the body was over already.
  if not s.owes: return
  var left = limit
  while s.sendOff < s.sendBuf.len:
    let n = min([s.sendWindow, c.connSendWindow, c.maxFrameSize, left,
                 s.sendBuf.len - s.sendOff])
    if n <= 0: return                          # wait for a WINDOW_UPDATE, or the next turn
    s.endSent = s.sendClosed and s.sendOff + n >= s.sendBuf.len and s.trailers.len == 0
    encodeDataInto(outbuf, streamId, s.sendBuf, s.sendOff, n, endStream = s.endSent)
    s.sendOff += n
    s.framed += n
    s.sendWindow -= n
    c.connSendWindow -= n
    left -= n
  s.sendBuf = ""
  s.sendOff = 0
  if s.sendClosed and not s.endSent:
    if s.trailers.len > 0:
      outbuf.add c.encodeHeaderFrames(streamId, s.trailers, endStream = true)
    else:
      outbuf.add encodeData(streamId, "", endStream = true)
    s.endSent = true

proc enlist(c: H2Conn, streamId: uint32, s: Stream) =
  ## Put a stream in line for `release` if it could send now.
  if s.inLine or not s.owes: return
  let hasData = s.sendOff < s.sendBuf.len
  if hasData and s.sendWindow <= 0: return     # a WINDOW_UPDATE brings it back
  s.inLine = true
  if not hasData: c.endLine.addLast streamId
  else:
    if c.sendLine.len > 2 * c.streams.len + 16:   # mostly streams that are gone
      var live = initDeque[uint32]()
      for id in c.sendLine:
        if id in c.streams: live.addLast id
      c.sendLine = live
    c.sendLine.addLast streamId

proc front(c: H2Conn, line: var Deque[uint32]): Stream =
  ## The first stream in `line` that can still send, or nil. What was dropped or blocked
  ## since it lined up falls out here.
  while line.len > 0:
    let s = c.streams.getOrDefault(line[0])
    if s != nil:
      if s.owes and (s.sendOff >= s.sendBuf.len or s.sendWindow > 0): return s
      s.inLine = false
    line.popFirst()

proc release*(c: H2Conn, outbuf: var string, limit = high(int)) =
  ## Frame staged request DATA into `outbuf` as far as the send windows allow, about
  ## `limit` bytes of it at most. Streams that want to send share that evenly, and take
  ## turns over several calls.
  while true:
    let s = c.front(c.endLine)
    if s == nil: break
    c.flush(c.endLine.popFirst(), s, 0, outbuf)
    s.inLine = false
  var left = limit
  for _ in 0 ..< c.sendLine.len:
    if left <= 0 or c.connSendWindow <= 0: break
    let s = c.front(c.sendLine)
    if s == nil: break
    let id = c.sendLine.popFirst()
    let before = s.framed
    c.flush(id, s, min(left, max(limit div (c.sendLine.len + 1), c.maxFrameSize)), outbuf)
    left -= s.framed - before
    s.inLine = false
    c.enlist(id, s)

proc sendable*(c: H2Conn): bool =
  ## Whether `release` has anything to frame.
  c.front(c.endLine) != nil or (c.connSendWindow > 0 and c.front(c.sendLine) != nil)

proc bodySent*(c: H2Conn, streamId: uint32): int =
  ## How many bytes of the request body have been framed; `high(int)` once the end of it
  ## has been as well. What the peer's end of the stream cut off never is.
  let s = c.streams.getOrDefault(streamId)
  if s == nil: 0 elif s.endSent and not s.sendAborted: high(int) else: s.framed

proc stage*(c: H2Conn, streamId: uint32, data: sink string): int {.discardable.} =
  ## Append `data` to the request body, for `release` to frame. Returns what `bodySent`
  ## comes to once it has. A stream whose send side is closed takes nothing.
  let s = c.streams.getOrDefault(streamId)
  if s == nil or s.endSent or s.sendClosed: return high(int)
  result = s.framed + s.sendBuf.len - s.sendOff + data.len
  if data.len == 0: return
  if s.sendBuf.len == 0: s.sendBuf = data      # moved: the usual case copies nothing
  else:
    if s.sendOff > 0:                          # drop the prefix that is out, in place
      let rest = s.sendBuf.len - s.sendOff
      moveMem(addr s.sendBuf[0], addr s.sendBuf[s.sendOff], rest)
      s.sendBuf.setLen(rest)
      s.sendOff = 0
    s.sendBuf.add data
  c.enlist(streamId, s)

proc stageEnd*(c: H2Conn, streamId: uint32, trailers: openArray[HeaderPair] = []) =
  ## The request body is complete, and `trailers` follow it.
  let s = c.streams.getOrDefault(streamId)
  if s == nil or s.endSent: return
  s.sendClosed = true
  if trailers.len > 0: s.trailers = @trailers
  c.enlist(streamId, s)

proc closeSendSide(streamId: uint32, s: Stream, outbuf: var string) =
  ## The peer finished the stream (complete response via END_STREAM, or RST_STREAM)
  ## while our send side may still be open. RFC 9113 8.1: a client that has the
  ## complete response SHOULD abort the rest of the request body -- so cancel the
  ## stream (RST_STREAM(CANCEL), like Go net/http) instead of pushing the remaining
  ## windowed-out DATA at a peer that no longer wants it. Beyond the SHOULD, this
  ## matters for real servers: hypercorn/python-h2 silently drop DATA on a stream
  ## they consider closed WITHOUT crediting their inbound connection window (h2
  ## issue #1210), so every late DATA frame permanently shrinks it -- late DATA on
  ## a long-lived mux slowly wedges the whole connection. The queued body is dropped
  ## and `endSent` blocks any further DATA. A fully-sent request (endSent) needs nothing; a
  ## peer-reset stream is already closed, so only the queue is dropped (no RST at a dead
  ## stream).
  if s.endSent: return
  if not s.reset:
    outbuf.add encodeRstStream(streamId, errCancel)
  s.sendBuf = ""
  s.sendOff = 0
  s.trailers.setLen(0)
  s.sendClosed = true
  s.endSent = true
  s.sendAborted = true

proc encodeRequestHead*(c: H2Conn, streamId: uint32, headers: openArray[HeaderPair],
                        endStream = false): string =
  ## The header block of a request. `headers` must start with the pseudo-headers (:method,
  ## :scheme, :path, :authority) in order, followed by regular headers. Without
  ## `endStream` a body has to follow, up to `finishSend` or `stageEnd`.
  result = c.encodeHeaderFrames(streamId, headers, endStream)
  let s = c.streams.getOrDefault(streamId)
  if s != nil and endStream:
    s.sendClosed = true
    s.endSent = true

proc flushed(c: H2Conn, streamId: uint32): string =
  let s = c.streams.getOrDefault(streamId)
  if s != nil: c.flush(streamId, s, high(int), result)

proc encodeRequest*(c: H2Conn, streamId: uint32, headers: openArray[HeaderPair],
                    body: string, trailers: openArray[HeaderPair] = []): string =
  ## A whole request with a buffered body, or as much of it as the send window allows
  ## now; the rest is released by `feed` as the peer sends WINDOW_UPDATE frames. With
  ## `trailers`, END_STREAM rides a trailing HEADERS block after the body (RFC 9113 8.1)
  ## rather than the last DATA frame.
  let bare = body.len == 0 and trailers.len == 0
  result = c.encodeRequestHead(streamId, headers, endStream = bare)
  if not bare:
    c.stage(streamId, body)
    c.stageEnd(streamId, trailers)
    result.add c.flushed(streamId)

proc sendDrained*(c: H2Conn, streamId: uint32): bool =
  ## True when every staged request-body byte is framed, so the caller may
  ## pull the next chunk -- keeping buffered upload memory to ~one chunk.
  let s = c.streams.getOrDefault(streamId)
  s == nil or s.sendOff >= s.sendBuf.len

proc sendComplete*(c: H2Conn, streamId: uint32): bool =
  ## True once the whole request (body, trailers, END_STREAM) has been framed for the
  ## wire. False while any of it is still owed, when the peer finished the stream first
  ## and the rest was aborted (`closeSendSide`), and for a stream already dropped.
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.endSent and not s.sendAborted

proc queueSend*(c: H2Conn, streamId: uint32, data: sink string): string =
  ## Send a streamed request-body chunk, as much of it as the send window allows now; the
  ## remainder is released by `feed` on WINDOW_UPDATE.
  c.stage(streamId, data)
  c.flushed(streamId)

proc finishSend*(c: H2Conn, streamId: uint32,
                 trailers: openArray[HeaderPair] = []): string =
  ## Mark the streamed request body complete (see `stageEnd`). What the send window still
  ## blocks is released, with the end of the stream, by `feed`.
  c.stageEnd(streamId, trailers)
  c.flushed(streamId)

proc replenishConn(c: H2Conn, n: int, outbuf: var string) =
  ## Give back connection-level receive-window credit for `n` consumed DATA bytes,
  ## batched. Every DATA frame's payload counts against the connection window,
  ## regardless of stream state (RFC 9113 6.9.1) -- see the DATA handler.
  c.connRecvPending += n
  if c.connRecvPending >= min(maxReplenish, c.connWindow div 2):
    outbuf.add encodeWindowUpdate(0, uint32(c.connRecvPending))
    c.connRecvWindow += c.connRecvPending    # the peer regains this much connection window
    c.connRecvPending = 0

proc replenishStream(c: H2Conn, sid: uint32, s: Stream, n: int, outbuf: var string) =
  ## Give back STREAM-level receive-window credit for `n` consumed bytes, batched:
  ## emit a WINDOW_UPDATE only once the unacked total crosses the threshold. The
  ## connection window is the caller's responsibility.
  s.recvPending += n
  if s.recvPending >= min(maxReplenish, c.streamWindow div 2):
    outbuf.add encodeWindowUpdate(sid, uint32(s.recvPending))
    s.recvWindow += s.recvPending            # the peer regains this much stream window
    s.recvPending = 0

proc replenishRecv(c: H2Conn, sid: uint32, s: Stream, n: int, outbuf: var string) =
  ## Give back stream- and connection-level receive-window credit for `n` consumed
  ## bytes on an active stream, batched: emit a WINDOW_UPDATE only once the unacked
  ## total crosses the threshold, so a large download costs a handful of control
  ## frames instead of one per DATA frame.
  c.replenishStream(sid, s, n, outbuf)
  c.replenishConn(n, outbuf)

proc hasNoContent(s: Stream): bool =
  ## Whether the response is one that never has content (RFC 9110 6.4.1).
  s.isHead or s.resp.status in [204, 304]

proc fail(s: Stream, sid: uint32, code: uint32, outbuf: var string) =
  ## A stream error (RFC 9113 5.4.2): reset the stream. The connection goes on.
  outbuf.add encodeRstStream(sid, code)
  s.reset = true
  s.ended = true
  closeSendSide(sid, s, outbuf)                # drop any queued body; no DATA after RST

proc malformedResponse(s: Stream, sid: uint32, outbuf: var string) =
  ## RFC 9113 8.1.1: a malformed response is a STREAM error (RST_STREAM), not a
  ## connection error -- the header block was already HPACK-decoded, so the shared
  ## dynamic table stays in sync and the connection survives. The driver surfaces the
  ## reset as a failed request.
  s.fail(sid, errProtocolError, outbuf)

proc declaredLength(value: string): int =
  ## A Content-Length value, or -1 if it is not one: digits only, though the same number
  ## several times over is allowed (RFC 9110 8.6).
  result = -1
  for part in value.split(','):
    let digits = part.strip(chars = {' ', '\t'})
    if digits.len notin 1 .. 18 or not digits.allCharsInSet(Digits): return -1
    let n = parseInt(digits)
    if result >= 0 and n != result: return -1
    result = n

proc applyHeaders(c: H2Conn, s: Stream, sid: uint32, outbuf: var string) =
  # HPACK is stateful, so every block must be decoded even when its fields are
  # dropped -- otherwise the dynamic table desyncs and later blocks corrupt. Decoded
  # fields are then validated (RFC 9113 8.2.1/8.2.2/8.3): a violation is a stream
  # error, kept separate from a COMPRESSION_ERROR (which the caller raises).
  var fields: seq[HeaderPair]
  if not c.dec.decode(c.hdrBuf, fields, keep = c.hdrBuf.len <= maxHeaderListBytes):
    s.fieldsTooLarge = true
    s.fail(sid, errCancel, outbuf)
    return
  var status = 0
  var statusSeen = false
  var headers: seq[(string, string)]
  var sawRegular = false
  var malformed = false
  var length = -1
  for (name, value) in fields:
    if malformed: break
    if name.len == 0:
      malformed = true; continue               # empty field name (8.2.1)
    if name[0] == ':':
      if s.sawFinal: malformed = true; continue          # pseudo-header in trailers (8.1)
      if sawRegular: malformed = true; continue          # pseudo after a regular field (8.3)
      # Exactly one :status of three digits, and no other pseudo-header (8.3.2).
      if name == ":status" and not statusSeen and value.len == 3 and
         value.allCharsInSet(Digits):
        statusSeen = true
        status = parseInt(value)
      else: malformed = true
      continue
    sawRegular = true
    for ch in name:                 # no uppercase, controls, blanks or colons (8.2.1)
      if ch in {'\0'..' ', 'A'..'Z', ':', '\x7f'..'\xff'}: malformed = true; break
    # A CR, LF or NUL in a value would start a new field wherever it is passed on as text.
    if value.find({'\r', '\n', '\0'}) >= 0: malformed = true
    if malformed: continue
    if name in connectionFields:
      malformed = true; continue                          # connection-specific field (8.2.2)
    if name == "te" and value.strip.toLowerAscii != "trailers":
      malformed = true; continue                          # TE may only be "trailers" (8.2.2)
    if name == "content-length" and not s.sawFinal:
      let n = declaredLength(value)
      if n < 0 or (length >= 0 and n != length): malformed = true; continue   # (8.1.1)
      length = n
    headers.add((name, value))
  if malformed:
    malformedResponse(s, sid, outbuf); return
  if s.sawFinal:
    # A header block after the final response is trailers (RFC 9113 8.1). Keep the
    # non-pseudo fields so the caller can read them off the response. Trailers MUST
    # carry END_STREAM; without it the response can never complete -- malformed.
    for h in headers: s.resp.trailers.add(h)
    if c.hdrEndStream:
      s.ended = true
      closeSendSide(sid, s, outbuf)  # complete response: abort an unsent body (8.1)
    else: malformedResponse(s, sid, outbuf)
    return
  if status in 100 .. 199:
    # Interim response (100 Continue, 103 Early Hints, ...): its headers do not
    # belong to the final response, and it MUST NOT carry END_STREAM (8.1). A 1xx with
    # END_STREAM is malformed (it would otherwise hang the request, `ended` unset);
    # otherwise discard it and wait for the final response in a later HEADERS block.
    if c.hdrEndStream: malformedResponse(s, sid, outbuf)
    return
  if not statusSeen or status < 100 or status > 599:
    malformedResponse(s, sid, outbuf); return             # missing/invalid :status
  s.sawFinal = true
  s.resp.status = status
  s.contentLength = length
  for h in headers: s.resp.headers.add(h)
  s.encoded = s.resp.headers.contentEncoding.len > 0
  if c.hdrEndStream:
    s.ended = true
    closeSendSide(sid, s, outbuf)    # complete response: abort an unsent body (8.1)

proc connFail(c: H2Conn, code: uint32, reason: string, outbuf: var string) =
  ## Fatal connection error: send GOAWAY and mark the connection unusable. Every
  ## stream then reports done (see `streamDone`), so drivers unwind and close.
  if c.fatal.len == 0:
    c.fatal = reason
    outbuf.add encodeGoAway(0, code)

proc isIdle(c: H2Conn, streamId: uint32): bool =
  ## Whether the stream was never opened: one of ours that is still to come, or one of the
  ## server's, which may open none (server push is off). A frame on it is a connection error
  ## (RFC 9113 5.1), other than PRIORITY.
  streamId mod 2 == 0'u32 or streamId >= c.nextId

proc stripPadding(c: H2Conn, off: var int, n: var int, outbuf: var string): bool =
  ## Narrow `off`/`n` -- a range inside the peeked frame's payload, which is still
  ## sitting in the decoder buffer -- past the padding of a padded DATA/HEADERS
  ## frame (RFC 9113 6.1/6.2): the first payload byte is the pad length and that
  ## many trailing bytes are the padding. Pure offset arithmetic, so the content is
  ## never sliced out of the buffer; the caller appends it straight from the
  ## decoder. A frame too short to hold the pad-length octet is a FRAME_SIZE_ERROR,
  ## and a pad length that meets or exceeds the payload a PROTOCOL_ERROR (GOAWAY
  ## sent, returns false).
  if n < 1:                                    # too short to hold the pad-length octet:
    c.connFail(errFrameSizeError, "padded frame with no pad length", outbuf)  # RFC 9113 4.2
    return false
  let padLen = int(c.frames.payloadByte(off))
  if padLen > n - 1:
    c.connFail(errProtocolError, "padding exceeds frame payload", outbuf)
    return false
  off += 1
  n -= 1 + padLen
  true

proc handleSettings(c: H2Conn, f: Frame, outbuf: var string) =
  ## RFC 9113 6.5: apply the peer's SETTINGS (or process an ACK). Rejects a
  ## non-zero stream, a bad length, and out-of-range values; adjusts every open
  ## stream's send window on an INITIAL_WINDOW_SIZE change and ACKs.
  if f.streamId != 0:                          # RFC 9113 6.5: SETTINGS is connection-level
    c.connFail(errProtocolError, "SETTINGS on a non-zero stream", outbuf); return
  if (f.flags and flagAck) != 0:
    if f.payload.len != 0:                     # RFC 9113 6.5: an ACK carries no payload
      c.connFail(errFrameSizeError, "SETTINGS ACK with a payload", outbuf)
    return
  if f.payload.len mod 6 != 0:                 # RFC 9113 6.5: length is a multiple of 6
    c.connFail(errFrameSizeError, "SETTINGS length not a multiple of 6", outbuf); return
  c.sawSettings = true                       # the peer's initial settings are in
  for (id, value) in parseSettings(f.payload):
    if id == settingsMaxFrameSize:
      if value < 16384'u32 or value > 16777215'u32:   # RFC 9113 6.5.2: [2^14, 2^24-1]
        c.connFail(errProtocolError, "SETTINGS_MAX_FRAME_SIZE out of range", outbuf)
        return
      c.maxFrameSize = int(value)
    elif id == settingsHeaderTableSize:
      # A lower limit must be answered at the start of the next header block (RFC 7541
      # 4.2), or the peer may fail the connection with a COMPRESSION_ERROR.
      if value < defaultTableSize: c.tableUpdateDue = true
    elif id == settingsEnablePush:
      if value != 0'u32:                              # RFC 9113 6.5.2: only 0 from a server
        c.connFail(errProtocolError, "SETTINGS_ENABLE_PUSH from a server must be 0", outbuf)
        return
    elif id == settingsMaxConcurrentStreams:
      c.maxConcurrent = int(value)
    elif id == settingsEnableConnectProtocol:
      # RFC 8441 3: 1 enables Extended CONNECT, 0 is the default, and there is no way back.
      if value > 1'u32 or (value == 0'u32 and c.peerConnectProtocol):
        c.connFail(errProtocolError,
          "SETTINGS_ENABLE_CONNECT_PROTOCOL must be 0 or 1, and stay 1", outbuf)
        return
      c.peerConnectProtocol = value == 1'u32
    elif id == settingsInitialWindowSize:
      # A value above 2^31-1 is a FLOW_CONTROL_ERROR (RFC 9113 6.5.2); reject
      # it before the delta arithmetic can corrupt every stream's send window.
      if value > 0x7fffffff'u32:
        c.connFail(errFlowControlError, "SETTINGS_INITIAL_WINDOW_SIZE too large", outbuf)
        return
      # Adjust every open stream's send window by the delta (RFC 9113 6.9.2). A delta that pushes any stream
      # window past 2^31-1 is a FLOW_CONTROL_ERROR (RFC 9113 6.9.2 MUST) -- the
      # WINDOW_UPDATE path bounds this too, but the delta path did not.
      let delta = int(value) - c.peerInitialWindow
      c.peerInitialWindow = int(value)
      for id, s in c.streams:
        if s.sendWindow.int64 + delta.int64 > 0x7fffffff'i64:
          c.connFail(errFlowControlError,
            "SETTINGS_INITIAL_WINDOW_SIZE delta overflows a stream send window", outbuf)
          return
        s.sendWindow += delta
        c.enlist(id, s)
  outbuf.add encodeSettingsAck()

proc handleData(c: H2Conn, h: FrameHeader, outbuf: var string) =
  ## RFC 9113 6.1: accept DATA on a live stream (appending to the body, enforcing
  ## the size cap and per-stream/connection flow-control windows) or account for
  ## and discard it on a reset/ended/unknown stream so the windows stay in sync.
  ##
  ## Takes the peeked frame HEADER, not a `Frame`: the payload is still in the
  ## decoder buffer and is copied straight into the response body (issue #400).
  ## The caller (`feed`) consumes the frame afterwards, including on every early
  ## return here, so a rejected frame still leaves the decoder advanced.
  if h.streamId == 0:                          # RFC 9113 6.1: DATA is never on stream 0
    c.connFail(errProtocolError, "DATA on stream 0", outbuf); return
  if c.isIdle(h.streamId):
    c.connFail(errProtocolError, "DATA on an idle stream", outbuf); return
  # Every DATA payload -- pad length byte and padding included (RFC 9113 6.9.1)
  # -- counts against the connection flow-control window, even on a stream we
  # have reset or never opened. Skipping that leaks the window and eventually
  # stalls a long-lived pooled/mux connection. Debit the window we granted and
  # fail the connection if the peer overran it (a peer that ignores flow control).
  c.connRecvWindow -= h.length
  if c.connRecvWindow < 0:
    c.connFail(errFlowControlError, "connection flow-control window exceeded", outbuf)
    return
  let s = c.streams.getOrDefault(h.streamId)
  if s != nil and s.ended and not s.reset:
    # DATA after END_STREAM: STREAM_CLOSED (RFC 9113 5.1). The response already
    # completed, so drop the stray bytes -- appending would grow memory without
    # bound when maxBodyBytes==0, or corrupt the delivered body when the extra DATA
    # rides the same feed batch -- and RST the stream; keep the conn window in sync.
    outbuf.add encodeRstStream(h.streamId, errStreamClosed)
    if h.length > 0: c.replenishConn(h.length, outbuf)
  elif s != nil and not s.reset and not s.sawFinal:
    # DATA before the final response headers, or with only a 1xx so far: malformed (8.1).
    s.began = true
    malformedResponse(s, h.streamId, outbuf)
    if h.length > 0: c.replenishConn(h.length, outbuf)
  elif s != nil and not s.reset:
    s.recvWindow -= h.length
    if s.recvWindow < 0:
      # Peer sent more than the per-stream receive window we advertised: a stream
      # FLOW_CONTROL_ERROR (RFC 9113 6.9.1). RST it; the connection survives (its
      # window was already debited and validated above). Those debited bytes are
      # dropped (never delivered, never acked via replenishRecv), so credit the
      # connection window back here -- otherwise this frame's payload leaks from the
      # connection window and a long-lived mux slowly stalls at conn-window 0. The
      # STREAM window is not replenished: the stream is dead, so its window is moot.
      s.fail(h.streamId, errFlowControlError, outbuf)
      if h.length > 0: c.replenishConn(h.length, outbuf)
    else:
      # Locate the content inside the payload (RFC 9113 6.1: a padded frame leads
      # with the pad-length octet and trails that many bytes), then copy it out of
      # the decoder buffer into the body in one pass -- no slice, no temporary.
      var contentOff = 0
      var contentLen = h.length
      if (h.flags and flagPadded) != 0 and
         not c.stripPadding(contentOff, contentLen, outbuf): return
      if contentLen > 0 and s.hasNoContent:
        # It was complete with its headers, as over http/1.1, so drop this, and take no
        # more of it: how much is coming, and whether it ever ends, nobody knows.
        if s.endSent and (h.flags and flagEndStream) == 0:
          outbuf.add encodeRstStream(h.streamId, errCancel)
        s.ended = true
        closeSendSide(h.streamId, s, outbuf)   # resets it too if the request is not all out
        c.replenishConn(h.length, outbuf)
        return
      if contentLen > 0 and s.resp.body.len == 0:
        # `takeBody` drains the body once per feed batch, so it restarts empty with
        # every batch and would regrow frame by frame. Size it once for the run of
        # DATA frames THIS stream is about to receive, not for everything still
        # buffered: on a multiplexed connection the rest of the read belongs to
        # other streams, and sizing each one to the whole read gave every stream
        # with any DATA in the batch a read-sized body, so a 64 KiB read carrying
        # one small frame for each of 200 sink streams allocated ~200 x 64 KiB of
        # live capacity queued in the sink (issue #408). A single-stream download
        # is still one run, so it is sized once for the whole read (issue #400).
        s.resp.body = newStringOfCap(c.frames.dataRunLen(h.streamId))
      c.frames.appendPayload(s.resp.body, contentOff, contentLen)
      s.bodyTotal += contentLen
      let bodyLimit = if s.bodyCap >= 0: s.bodyCap else: c.maxBodyBytes
      let over = if s.encoded: s.resp.body.len > wireCap(bodyLimit)
                 else: s.bodyTotal > bodyLimit
      if bodyLimit > 0 and over:               # over the size cap: RST
        s.tooLarge = true
        s.fail(h.streamId, errCancel, outbuf)
        c.replenishConn(h.length, outbuf)      # still owe the connection window
      else:
        if h.length > 0:
          if s.sinkMode:
            # Hold the stream window for the BODY bytes until the sink consumes
            # them (via ackRecv); still replenish the shared connection window so
            # other streams don't stall. The padding overhead (pad length byte +
            # padding) is debited from the stream window too (RFC 9113 6.9.1) but
            # is never delivered to the sink, so ackRecv would never return it --
            # return it to the stream window now, or the window leaks (1 + padLen)
            # per padded frame and the download eventually stalls at window 0.
            let padOverhead = h.length - contentLen
            if padOverhead > 0: c.replenishStream(h.streamId, s, padOverhead, outbuf)
            c.replenishConn(h.length, outbuf)
          else:
            c.replenishRecv(h.streamId, s, h.length, outbuf)
        if (h.flags and flagEndStream) != 0:
          s.ended = true
          closeSendSide(h.streamId, s, outbuf) # complete response: abort an unsent body (8.1)
  elif h.length > 0:
    c.replenishConn(h.length, outbuf)          # reset/unknown stream: keep the conn window in sync

proc handleWindowUpdate(c: H2Conn, f: Frame, outbuf: var string) =
  ## RFC 9113 6.9: grow the connection or a stream's send window (rejecting a bad
  ## length, a zero increment, and an overflow past 2^31-1).
  if f.payload.len != 4:                       # RFC 9113 6.9: exactly 4 octets
    c.connFail(errFrameSizeError, "WINDOW_UPDATE length not 4", outbuf)
    return
  let inc = int(readU32(f.payload, 0) and 0x7fffffff'u32)
  if f.streamId == 0:                          # connection-level
    if inc == 0:                               # RFC 9113 6.9: illegal
      c.connFail(errProtocolError, "WINDOW_UPDATE increment 0 on the connection", outbuf)
    # A window that would exceed 2^31-1 is a FLOW_CONTROL_ERROR (RFC 9113 6.9.1);
    # rejecting it also prevents `connSendWindow` from overflowing to a negative.
    elif c.connSendWindow.int64 + inc.int64 > 0x7fffffff'i64:
      c.connFail(errFlowControlError, "connection send window overflow", outbuf)
    else: c.connSendWindow += inc
    return
  if c.isIdle(f.streamId):
    c.connFail(errProtocolError, "WINDOW_UPDATE on an idle stream", outbuf)
    return
  let s = c.streams.getOrDefault(f.streamId)
  # Nothing more is sent on a stream that has ended, so its window means nothing. Above all
  # it cannot take back a response that is complete (#623).
  if s == nil or s.ended: return
  if inc == 0: s.fail(f.streamId, errProtocolError, outbuf)
  elif s.sendWindow.int64 + inc.int64 > 0x7fffffff'i64:
    s.fail(f.streamId, errFlowControlError, outbuf)
  else:
    s.sendWindow += inc
    c.enlist(f.streamId, s)

proc handleHeadersOrContinuation(c: H2Conn, h: FrameHeader, outbuf: var string) =
  ## RFC 9113 6.2/6.10: assemble a (possibly multi-frame) header block on a stream.
  ## Strips HEADERS padding/priority, buffers the fragment across CONTINUATION, and
  ## on END_HEADERS decodes it -- delivering to the stream, or (for a reset/unknown
  ## stream) decode-then-discard to keep the shared HPACK table in sync. The 6.10
  ## open/close gate and the CONTINUATION-flood size cap run here too. There is one buffer:
  ## no other block can begin before this one has ended.
  ##
  ## Takes the peeked frame HEADER, not a `Frame`: the fragment is still in the
  ## decoder buffer, padding and the priority block are skipped by offset
  ## arithmetic, and what is left is appended to the header buffer with a single
  ## copy -- instead of materializing the payload, copying it, slicing the padding
  ## and priority off it, and appending that (issue #413). The caller (`feed`)
  ## consumes the frame afterwards, including on every early return here.
  if h.streamId == 0:                          # RFC 9113 6.2/6.10: never on stream 0
    c.connFail(errProtocolError, "HEADERS/CONTINUATION on stream 0", outbuf); return
  let s = c.streams.getOrDefault(h.streamId)
  # A HEADERS opening a server-initiated (even) or never-allocated (idle, at/above
  # nextId) stream is illegal for a client (RFC 9113 5.1.1); a late frame on an
  # already-completed odd stream below nextId (s == nil) stays tolerated. The 6.10
  # gate already rejects a stray CONTINUATION, so this guards HEADERS only.
  if h.typ == uint8(ftHeaders) and c.isIdle(h.streamId):
    c.connFail(errProtocolError, "HEADERS on an idle or server-initiated stream", outbuf)
    return
  # Open (or close) the header block per END_HEADERS, so the 6.10 gate above knows
  # whether a CONTINUATION must follow -- tracked even for an unknown stream.
  c.contHeaderStream = if (h.flags and flagEndHeaders) != 0: 0'u32 else: h.streamId
  var fragOff = 0
  var fragLen = h.length
  if h.typ == uint8(ftHeaders):
    # Only HEADERS carries padding / priority; a CONTINUATION is a raw
    # fragment. Skip past the pad byte + trailing padding, then the 5-byte
    # priority block (stream dependency + weight), so the range left is the
    # header block fragment HPACK expects. Done for every stream (including a
    # reset/unknown one) so the fragment fed to HPACK is correct.
    if (h.flags and flagPadded) != 0 and
       not c.stripPadding(fragOff, fragLen, outbuf): return
    if (h.flags and flagPriority) != 0:
      if fragLen < 5:                        # missing the 5-byte priority block:
        c.connFail(errFrameSizeError, "HEADERS priority block truncated", outbuf)  # RFC 9113 4.2
        return
      fragOff += 5
      fragLen -= 5
    c.hdrBuf.setLen(0)
    c.hdrWire = 0
    c.hdrEndStream = (h.flags and flagEndStream) != 0
    if s != nil and s.ended and not s.reset:
      # HEADERS after END_STREAM, as for DATA: STREAM_CLOSED (RFC 9113 5.1). The response is
      # complete and stays as it is.
      outbuf.add encodeRstStream(h.streamId, errStreamClosed)
  let wanted = s != nil and not s.ended
  if wanted: s.began = true
  c.hdrWire += 9 + h.length                    # with the frame header: empty ones count too
  if c.hdrWire > maxHeaderWire:
    c.connFail(errEnhanceYourCalm, "header block exceeds the size cap", outbuf)
    return
  c.frames.appendPayload(c.hdrBuf, fragOff, fragLen)
  if (h.flags and flagEndHeaders) == 0: return
  # HPACK is stateful: EVERY header block on the connection must be decoded to keep the
  # shared dynamic table in sync (RFC 7541), or a later indexed reference resolves to the
  # wrong pair -- silently misattributed headers, or a spurious COMPRESSION_ERROR. So the
  # block of a stream that is ended, reset or gone is decoded too, for nothing else.
  #
  # Any HPACK decoding failure (truncated block, integer overflow, a table-size update over
  # the advertised max) is a connection-level COMPRESSION_ERROR.
  try:
    if wanted: c.applyHeaders(s, h.streamId, outbuf)
    else:
      var none: seq[HeaderPair]
      discard c.dec.decode(c.hdrBuf, none, keep = false)
  except ValueError as e:
    c.connFail(errCompressionError, e.msg, outbuf)
  if c.hdrBuf.len > defaultMaxFrameSize: c.hdrBuf = ""    # not kept for the next one

proc handleGoAway(c: H2Conn, f: Frame, outbuf: var string) =
  ## RFC 9113 6.8: a GOAWAY is at least 8 octets (lastStreamId + errorCode) on the
  ## connection; record the peer's shutdown so `streamDone`/`streamUnprocessed` can
  ## draw the graceful-vs-abrupt boundary.
  if f.streamId != 0:                          # RFC 9113 6.8: GOAWAY is connection-level
    c.connFail(errProtocolError, "GOAWAY on a non-zero stream", outbuf); return
  if f.payload.len < 8:
    c.connFail(errFrameSizeError, "GOAWAY frame too short", outbuf)
    return
  c.goneAway = true
  c.goAwayLastId = readU32(f.payload, 0) and 0x7fffffff'u32
  c.goAwayErr = readU32(f.payload, 4)

proc handlePing(c: H2Conn, f: Frame, outbuf: var string) =
  ## RFC 9113 6.7: PING is connection-level and exactly 8 octets; echo a non-ACK
  ## PING back with the ACK flag set.
  if f.streamId != 0:                          # RFC 9113 6.7: PING is connection-level
    c.connFail(errProtocolError, "PING on a non-zero stream", outbuf); return
  if f.payload.len != 8:                        # RFC 9113 6.7: exactly 8 octets
    c.connFail(errFrameSizeError, "PING length not 8", outbuf); return
  if (f.flags and flagAck) == 0:
    outbuf.add encodePing(f.payload, ack = true)

proc handleRstStream(c: H2Conn, f: Frame, outbuf: var string) =
  ## RFC 9113 6.4: RST_STREAM is exactly 4 octets and never on stream 0; it ends the
  ## stream (recording REFUSED_STREAM as safe-to-retry), but a RST that arrives after
  ## END_STREAM is ignored for delivery so an already-complete response is kept.
  if f.streamId == 0:                          # RFC 9113 6.4: RST_STREAM never on stream 0
    c.connFail(errProtocolError, "RST_STREAM on stream 0", outbuf); return
  if f.payload.len != 4:                        # RFC 9113 6.4: exactly 4 octets
    c.connFail(errFrameSizeError, "RST_STREAM length not 4", outbuf); return
  if c.isIdle(f.streamId):                      # (6.4 again)
    c.connFail(errProtocolError, "RST_STREAM on an idle stream", outbuf); return
  let s = c.streams.getOrDefault(f.streamId)
  if s != nil and not s.ended:
    # RFC 9113 8.1: a server may send END_STREAM and then RST_STREAM(NO_ERROR) to
    # abort the request body after answering early (e.g. 413). A client MUST NOT
    # discard the already-complete response because of that trailing RST. So once
    # the stream has ended, ignore a subsequent RST for delivery (issue #259);
    # only a RST that arrives before END_STREAM aborts the response.
    # Not processed (see `streamUnprocessed`), or so it says: a server that has begun to
    # answer has done something with the request.
    s.refused = not s.began and readU32(f.payload, 0) == errRefusedStream
    s.reset = true
    s.resetByPeer = true
    s.ended = true
    closeSendSide(f.streamId, s, outbuf)     # drop any queued body; no DATA after RST

proc admit(c: H2Conn, typ: uint8, streamId: uint32, outbuf: var string): bool =
  ## The connection-level gates every incoming frame must pass before its handler
  ## runs, in RFC order. Shared by the `Frame` path and the DATA fast path, which
  ## reads its payload straight out of the decoder, so both are gated identically.
  ## False means the frame must be dropped (and still consumed from the decoder).
  if c.fatal.len > 0: return false
    # A fatal connection error already sent GOAWAY. RFC 9113 5.4.1: stop processing --
    # do not ACK/apply later frames in the same feed batch, and in particular do not
    # decode further header blocks against a known-corrupt HPACK table after a
    # COMPRESSION_ERROR. The driver observes `connError` and unwinds.
  if not c.sawFirstFrame:                     # RFC 9113 3.4: server preface is SETTINGS
    c.sawFirstFrame = true
    if typ != uint8(ftSettings):
      c.connFail(errProtocolError, "server preface: first frame not SETTINGS", outbuf)
      return false
  # RFC 9113 6.10: once a HEADERS lacks END_HEADERS, ONLY a CONTINUATION on that
  # same stream may follow until END_HEADERS -- any other frame (or one on another
  # stream) is a connection error. A CONTINUATION with no open block is likewise.
  if c.contHeaderStream != 0:
    if typ != uint8(ftContinuation) or streamId != c.contHeaderStream:
      c.connFail(errProtocolError, "expected CONTINUATION on the open header block", outbuf)
      return false
  elif typ == uint8(ftContinuation):
    c.connFail(errProtocolError, "CONTINUATION with no open header block", outbuf)
    return false
  true

proc handle(c: H2Conn, f: Frame, outbuf: var string) =
  ## Dispatch a decoded frame. The frames whose payload is bulk data -- DATA and
  ## the header-block carriers (HEADERS, CONTINUATION, PUSH_PROMISE) -- never
  ## arrive here: `feed` routes them to handlers that read the payload straight
  ## out of the decoder buffer instead.
  if not c.admit(f.typ, f.streamId, outbuf): return
  case f.typ
  of uint8(ftSettings):
    c.handleSettings(f, outbuf)
  of uint8(ftPing):
    c.handlePing(f, outbuf)
  of uint8(ftGoAway):
    c.handleGoAway(f, outbuf)
  of uint8(ftRstStream):
    c.handleRstStream(f, outbuf)
  of uint8(ftWindowUpdate):
    c.handleWindowUpdate(f, outbuf)
  of uint8(ftPriority):                        # deprecated: its content is ignored
    if f.streamId == 0:                        # RFC 9113 6.3
      c.connFail(errProtocolError, "PRIORITY on stream 0", outbuf)
  else:
    discard # the frames `feed` handles off the decoder buffer, and
            # unknown types: ignore

proc receive*(c: H2Conn, data: string): string =
  ## Consume received bytes; return the control frames (ACKs, window updates, resets) to
  ## send. They need not go out before anything else, only in order. `touchedStreams` says
  ## which streams may have changed.
  c.touched.setLen(0)
  c.frames.feed(data)
  var h: FrameHeader
  var f: Frame
  while c.frames.peek(h):
    if h.streamId != 0 and (c.touched.len == 0 or c.touched[^1] != h.streamId):
      c.touched.add h.streamId
    case h.typ
    of uint8(ftData):
      # The download hot path: hand the DATA handler the header and let it copy
      # the payload out of the decoder buffer into the response body directly
      # (issue #400). A frame the gates reject is still consumed, exactly as
      # `next` would have, so the loop always makes progress.
      if c.admit(h.typ, h.streamId, result):
        c.handleData(h, result)
      c.frames.consume()
    of uint8(ftHeaders), uint8(ftContinuation):
      # Same for a header block: the fragment is appended to the stream's header
      # buffer straight from the decoder, padding and priority skipped by offset
      # (issue #413).
      if c.admit(h.typ, h.streamId, result):
        c.handleHeadersOrContinuation(h, result)
      c.frames.consume()
    of uint8(ftPushPromise):
      # We advertised SETTINGS_ENABLE_PUSH=0, so a PUSH_PROMISE is a PROTOCOL_ERROR.
      # Handled off the header too: the promised header block is never read, so
      # there is no reason to materialize the payload before tearing down.
      if c.admit(h.typ, h.streamId, result):
        c.connFail(errProtocolError, "unexpected PUSH_PROMISE (push disabled)", result)
      c.frames.consume()
    else:
      discard c.frames.next(f)      # peek proved a complete frame is buffered
      c.handle(f, result)
  if c.frames.frameSizeError:                 # a peer frame exceeded the max frame size
    c.connFail(errFrameSizeError, "frame size error", result)

proc touchedStreams*(c: H2Conn): lent seq[uint32] = c.touched
  ## The streams that the last `receive` had frames for, perhaps more than once.

proc feed*(c: H2Conn, data: string): string =
  ## Consume received bytes; return what to send now: control frames, and the request
  ## DATA that the peer has made room for.
  result = c.receive(data)
  if c.fatal.len == 0: c.release(result)

proc connError*(c: H2Conn): string = c.fatal
  ## Non-empty when a connection error (bad preface, oversized frame, unexpected
  ## PUSH_PROMISE) tore the connection down; the request should fail and not reuse it.

proc streamDone*(c: H2Conn, streamId: uint32): bool =
  ## True when the stream has ended (or been reset), or the connection is gone.
  ## A GOAWAY(NO_ERROR) is a graceful shutdown: streams with id <= goAwayLastId
  ## will still be completed by the peer (RFC 9113 6.8), so they are NOT treated
  ## as done here -- the driver keeps reading until END_STREAM, or the connection
  ## actually drops (surfaced as a truncation). Only streams above goAwayLastId,
  ## or any stream once the GOAWAY carries a non-NO_ERROR code (abrupt teardown),
  ## are terminal. The unprocessed-check in `streamUnprocessed` uses the same
  ## boundary. A fatal connection error is always terminal.
  if c.fatal.len > 0: return true
  if c.goneAway and (streamId > c.goAwayLastId or c.goAwayErr != errNoError):
    return true
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.ended

proc streamEnded*(c: H2Conn, streamId: uint32): bool =
  ## The stream itself received END_STREAM or RST_STREAM (independent of GOAWAY).
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.ended

proc streamReset*(c: H2Conn, streamId: uint32): bool =
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.reset

proc streamResetByPeer*(c: H2Conn, streamId: uint32): bool =
  ## Whether it was the peer that reset the stream. What it sent before that is good, unlike
  ## the response of a stream that we have reset.
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.resetByPeer

proc streamTooLarge*(c: H2Conn, streamId: uint32): bool =
  ## The stream was RST because its body exceeded `maxBodyBytes`.
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.tooLarge

proc streamFieldsTooLarge*(c: H2Conn, streamId: uint32): bool =
  ## The stream was RST because a header or trailer section was over a limit.
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.fieldsTooLarge

proc streamDisowned*(c: H2Conn, streamId: uint32): bool =
  ## Whether the peer's GOAWAY leaves the stream out before it has ended.
  let s = c.streams.getOrDefault(streamId)
  c.goneAway and streamId > c.goAwayLastId and not (s != nil and s.ended)

proc streamUnprocessed*(c: H2Conn, streamId: uint32): bool =
  ## The peer signalled the request was not processed -- RST_STREAM with
  ## REFUSED_STREAM, or a stream id above GOAWAY's last-processed id -- so it is
  ## safe to retry even a non-idempotent method. A stream that was over when the GOAWAY
  ## came keeps its outcome: a complete response is proof enough of the processing, and so
  ## is one that has only begun.
  let s = c.streams.getOrDefault(streamId)
  if s != nil and s.ended: s.refused
  else: c.goneAway and streamId > c.goAwayLastId and (s == nil or not s.began)

const h2FieldsTooLargeErr* =
  "navi: http/2 header section exceeds " & $maxHeaderListBytes & " bytes, or " &
  $defaultMaxHeaderList & " decoded"

const bodyLengthErr* =
  "navi: response body length does not match the declared Content-Length"

proc streamLengthMismatch*(c: H2Conn, streamId: uint32): bool =
  ## A cleanly-ended response whose received body length disagrees with its declared
  ## Content-Length -- malformed (RFC 9113 8.1.1), so the caller must not accept the
  ## truncated body as complete. Skips responses that carry no body by definition:
  ## HEAD, and 1xx / 204 / 304 statuses.
  let s = c.streams.getOrDefault(streamId)
  if s == nil or not s.ended or s.reset: return false
  if s.hasNoContent or s.resp.status < 200: return false
  s.contentLength >= 0 and s.contentLength != s.bodyTotal

proc takeBody*(c: H2Conn, streamId: uint32): string =
  ## Drain and return the response-body bytes buffered for `streamId` so far, for
  ## incremental delivery to a sink; clears the buffer so a large download stays
  ## bounded rather than accumulating the whole body. (`contentEncoding` says
  ## how to decode the chunks as they arrive.)
  let s = c.streams.getOrDefault(streamId)
  if s != nil and s.resp.body.len > 0:
    result = move(s.resp.body)
    s.resp.body = ""

proc contentEncoding*(c: H2Conn, streamId: uint32): string =
  ## The response's Content-Encoding once the HEADERS block has arrived; "" if absent.
  let s = c.streams.getOrDefault(streamId)
  if s != nil: result = s.resp.headers.contentEncoding

proc headersReady*(c: H2Conn, streamId: uint32): bool =
  ## True once the final (non-1xx) response HEADERS block has arrived, so status
  ## and headers can be read while the body is still streaming. Lets a pull-based
  ## caller return a handle after the headers and drain the body on demand.
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.sawFinal

proc responseBegan*(c: H2Conn, streamId: uint32): bool =
  ## True once the peer has sent ANY response HEADERS for the stream -- a 1xx interim
  ## (100/103/...) or the final block. Used to classify a connection drop: if a
  ## response began, the request was not "unprocessed", so the drop is a truncation,
  ## not a safe keep-alive race. (`headersReady` alone misses the 1xx-then-drop case.)
  let s = c.streams.getOrDefault(streamId)
  s != nil and s.began

proc respSnapshot*(c: H2Conn, streamId: uint32): H2Response =
  ## Status + headers snapshot (empty body) WITHOUT dropping the stream, so a
  ## streaming caller can read the headers and then keep draining the body. Use
  ## `takeResponse` (which deletes the stream) only once the body is drained.
  let s = c.streams.getOrDefault(streamId)
  if s != nil:
    result.status = s.resp.status
    result.headers = s.resp.headers

proc peekResponse*(c: H2Conn, streamId: uint32): lent H2Response =
  ## What is there of the response of a stream that exists, not copied.
  c.streams[streamId].resp

proc setStreamMaxBody*(c: H2Conn, streamId: uint32, maxBody: int) =
  ## Cap THIS stream's response body at `maxBody` bytes (0 = uncapped), overriding
  ## the connection-wide `maxBodyBytes` it was opened with. A shared connection serves
  ## requests whose `maxResponseBytes` may differ from its opener's -- live
  ## configuration changed between requests, or the sync client's pooled h2 connection
  ## carrying an uncapped `sse()` stream and the caller's capped requests in turn
  ## (#466) -- so the cap belongs to the stream, not to the connection. Call it right
  ## after `openStream`, before any DATA can arrive.
  let s = c.streams.getOrDefault(streamId)
  if s != nil: s.bodyCap = max(0, maxBody)

proc skim*(c: H2Conn, streamId: uint32, most: int): bool =
  ## Nobody wants the body of this response any more. Whether it is worth waiting for its
  ## end all the same, which spares the peer a reset: not if it is known to have more than
  ## `most` bytes, and it is reset as soon as it turns out to.
  let s = c.streams.getOrDefault(streamId)
  if s == nil or max(s.contentLength, s.bodyTotal) > most: return false
  s.bodyCap = most
  s.encoded = false                    # of what is on the wire
  true

proc setSinkMode*(c: H2Conn, streamId: uint32) =
  ## Defer this stream's receive-window replenishment to `ackRecv`, so the stream
  ## window is held until a (possibly slow) sink has consumed the delivered bytes.
  ## Use for a streaming download that must apply backpressure to the peer.
  let s = c.streams.getOrDefault(streamId)
  if s != nil: s.sinkMode = true

proc openTunnelStream*(c: H2Conn): uint32 =
  ## Open a stream for an Extended CONNECT tunnel (RFC 8441): `openStream` with the
  ## receive window gated (sink mode) from the start, so the tunnel's inbound bytes
  ## are bounded by the advertised window until the application consumes and acks
  ## them. A tunnel reader can be blocked for a long time (a large send waiting on
  ## the peer's WINDOW_UPDATE), and an eagerly replenished window buffers the peer's
  ## flood without bound there (#407).
  result = c.openStream()
  c.setSinkMode(result)

proc ackRecv*(c: H2Conn, streamId: uint32, n: int): string =
  ## Acknowledge that the sink consumed `n` received body bytes, replenishing the
  ## STREAM receive window (batched, like the eager path). For a sinkMode stream
  ## whose DATA handler deferred the stream-level WINDOW_UPDATE, this releases it;
  ## holding it until now is what turns a slow consumer into peer backpressure.
  ## (The connection window is replenished in the DATA handler, so other streams
  ## are never starved.) Returns the WINDOW_UPDATE bytes to send, if any.
  let s = c.streams.getOrDefault(streamId)
  if s == nil: return
  c.replenishStream(streamId, s, n, result)

proc takeResponse*(c: H2Conn, streamId: uint32): H2Response =
  ## Return the stream's response and drop the stream.
  let s = c.streams.getOrDefault(streamId)
  if s != nil:
    result = move s.resp
    c.streams.del(streamId)

proc resetStream*(c: H2Conn, streamId: uint32): string =
  ## Encode RST_STREAM(CANCEL) for a stream the client is abandoning (a streaming
  ## download whose handle is closed before the body is fully read) and drop the
  ## stream locally, so the peer stops sending DATA and the stream state is freed.
  let s = c.streams.getOrDefault(streamId)
  if s != nil:
    result = encodeRstStream(streamId, errCancel)
    c.streams.del(streamId)

proc nextStreamExhausted*(c: H2Conn): bool = c.nextId >= 0x7fffffff'u32
  ## Client stream ids are odd and bounded by 2^31-1 (RFC 9113 5.1.1). Once `nextId`
  ## reaches the limit, opening another stream would let the frame encoder's u31 mask
  ## silently alias an old id, so the connection must be retired instead.

proc canReuse*(c: H2Conn): bool =
  not c.goneAway and c.fatal.len == 0 and not c.nextStreamExhausted
