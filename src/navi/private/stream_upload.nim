## The request body of a sync `stream()` call, sent while the response is read.
## `include`d by navi.nim before stream_download; shares its imports. Not a standalone
## module.
##
## There is no background task here: the thread that reads the response also sends the
## body. Every read of the response goes through `recvSome(Duplex)` (or `h3Turn` on h3),
## which takes at most one step of the upload before it looks for input, so each side
## moves whenever the other cannot. What it cannot do is look for input while the body
## producer itself blocks.

type
  UploadBody = ref object
    bodyStream: BodyProducer         ## the producer, or
    body: string                     ## a buffered body, sent in slices from `off`
    off: int
    trailers: Headers                ## known up front
    trailersAtEnd: TrailerProducer   ## asked for once the source has ended
    cancel: CancelToken
    pulled: bool     ## the source has been asked for a chunk: a producer cannot be
                     ## replayed from here on
    ended: bool      ## the whole body and its end marker are queued
    stopped: bool    ## nobody wants the rest

  Duplex = ref object
    ## An h1/h2 connection used in both directions at once. Stands in for the `Conn` in
    ## the engine's read templates.
    conn: Conn
    up: UploadBody
    chunked: bool        ## h1 framing
    h2: H2Conn           ## nil on h1
    sid: uint32
    wire: string         ## bytes to write, from `off`
    off: int
    control: int         ## bytes of h2 control frames queued since `wire` was last empty
    broken: bool         ## a write failed. What the server sent before it closed is
                         ## still worth reading, so only the write side is given up.

const uploadSliceSize = 64 * 1024   ## write size for a buffered body
const maxQueuedControl = 1024 * 1024
  ## Most control-frame bytes to hold for a peer that does not read them. Our own frames
  ## come nowhere near it; the answers to a flood of PING or SETTINGS would, without end.

proc newUpload(req: Request, trailersAtEnd: TrailerProducer,
               cancel: CancelToken): UploadBody =
  UploadBody(bodyStream: req.bodyStream, body: req.body, trailers: req.trailers,
             trailersAtEnd: trailersAtEnd, cancel: cancel)

proc nextChunk(up: UploadBody): string =
  ## The next non-empty chunk, or "" at end of body.
  throwIfCancelled(up.cancel)
  up.pulled = true
  if up.bodyStream != nil:
    {.cast(gcsafe).}: result = up.bodyStream()
  elif up.off < up.body.len:
    result = up.body[up.off ..< min(up.off + uploadSliceSize, up.body.len)]
    up.off += result.len

proc lastTrailers(up: UploadBody): Headers =
  ## The trailers to send, now that the body has ended.
  result = up.trailers
  if up.trailersAtEnd == nil: return
  let late = up.trailersAtEnd()
  validateTrailers(late)               # CR/LF injection: `validateRequest` ran long ago
  for (k, v) in late.pairs: result.add(k, v)

proc pending(d: Duplex): bool = d.off < d.wire.len
  ## Whether bytes are waiting to be written.

proc uploading(d: Duplex): bool =
  ## Whether the body is still wanted and has more to come.
  not (d.up.ended or d.up.stopped or d.broken) and
    (d.h2 == nil or not d.h2.streamDone(d.sid))

proc sent(d: Duplex): bool = d.up.ended and not d.pending and not d.broken
  ## Whether the whole request, end marker included, was written.

proc queueNext(d: Duplex) =
  ## Ask the source for its next chunk and queue it, or the end of the body.
  let chunk = d.up.nextChunk()
  if d.h2 != nil:
    if chunk.len > 0: d.wire.add d.h2.queueSend(d.sid, chunk)
    else:
      d.wire.add d.h2.finishSend(d.sid, h2TrailerList(d.up.lastTrailers()))
      if d.h2.sendComplete(d.sid): d.up.ended = true
      else: d.up.stopped = true        # the server finished the stream first
  elif chunk.len > 0:
    d.wire.add(if d.chunked: encodeChunk(chunk) else: chunk)
    # A body with a content-length has no end marker: the server may answer right after
    # its last byte.
    if not d.chunked and d.up.off == d.up.body.len: d.up.ended = true
  else:
    if d.chunked: d.wire.add finalChunk(d.up.lastTrailers())
    d.up.ended = true

proc flushSome(d: Duplex): bool =
  ## Write what goes out without waiting. Whether anything did.
  if not d.pending: return false
  var n = 0
  try: n = d.conn.trySend(d.wire, d.off)
  except IOError, OSError:
    d.broken = true
    d.wire.setLen(0)
    d.off = 0
    return false
  d.off += n
  if not d.pending:
    d.wire.setLen(0)
    d.off = 0
    d.control = 0
  n > 0

proc sendAll(d: Duplex, data: string) =
  ## Queue control frames, and body the peer's flow control has released. Written by the
  ## next `recvSome`, since writing them here could wait on a peer that waits on us.
  if d.broken: return
  d.wire.add data
  d.control += data.len
  for (_, n) in dataFrameLens(data): d.control -= 9 + n
  if d.control > maxQueuedControl:
    raise newException(IOError,
      "navi: http/2 peer sends control frames without reading the answers")

proc recvSome(d: Duplex): string =
  ## The next bytes of the response, sending the request body meanwhile.
  while d.pending or d.uploading:
    d.conn.checkDeadline()
    if not d.pending and (d.h2 == nil or d.h2.sendDrained(d.sid)):
      d.queueNext()
      if d.up.bodyStream != nil:
        # The server may have answered while the producer was at work. Read that before
        # writing again: if it has closed too, the write draws a reset, and a reset can
        # take an answer that nobody has read (on Windows it does).
        let got = d.conn.tryRecv()
        if not got.blocked: return got.data
    let moved = d.flushSome()
    let got = d.conn.tryRecv()
    if not got.blocked: return got.data
    if not moved and not d.broken: d.conn.waitEither(write = d.pending)
  d.conn.recvSome()

proc closedCleanly(d: Duplex): bool = d.conn.closedCleanly()

proc finish(d: Duplex): bool =
  ## The response has ended: end the upload with it. True when the connection has nothing
  ## of this exchange left to write, so it may carry another request.
  d.up.stopped = true
  if d.h2 != nil or d.up.ended:        # else this connection is done for in any case
    while d.flushSome(): discard
  not d.pending and not d.broken

proc h1OpenDuplex(conn: Conn, req: Request, up: UploadBody,
                  parser: var H1Parser): Duplex =
  ## Send the head and read up to the end of the response headers, sending the body
  ## meanwhile. The duplex counterpart of the engine's `h1SendAndReadHeaders`, which
  ## writes the whole body before it reads anything. Raises like it does.
  result = Duplex(conn: conn, up: up,
    chunked: up.bodyStream != nil or req.trailers.len > 0 or up.trailersAtEnd != nil)
  let gated = req.expectContinueMs > 0 and req.sendsExpectContinue()
  parser = initH1Parser(true, req.verb == HEAD)
  let head = serializeHead(req, result.chunked, gated, conn.proxyAuth)   # (may refuse, too)
  try: conn.sendAll(head)
  except TimeoutError: raise           # the peer stalled; that is no keep-alive race
  except CatchableError as e:
    raise newException(KeepAliveRaceError,
      "navi: http/1.1 send failed before any response: " & e.msg)
  let hungUp = gated and h1AwaitExpect(conn, parser, req.expectContinueMs)
  if parser.headersReady or parser.finished:
    # Answered without a 100: the server does not want the body. It may still wait for
    # it, so this connection must not carry another request (see `markBodySkipped`).
    parser.markBodySkipped()
    up.stopped = true
  # (A server that hung up gets no body: the producer stays untouched, for a replay.)
  while not hungUp and not parser.headersReady and not parser.finished:
    let chunk = result.recvSome()
    if chunk.len == 0: parser.eof(); break
    parser.feed(chunk)
  if not parser.headersReady and not parser.finished:
    if parser.responseBegan:
      raise newException(IOError,
        "navi: http/1.1 connection closed after an interim response")
    raise newException(KeepAliveRaceError,
      "navi: http/1.1 connection closed before response")

proc h2OpenDuplex(conn: Conn, h2: H2Conn, req: Request, up: UploadBody,
                  cap: int): Duplex =
  ## `h1OpenDuplex` for a stream of an h2 connection.
  let sid = h2.openStream()
  if cap >= 0: h2.setStreamMaxBody(sid, cap)   # this requester's cap, not the conn's
  result = Duplex(conn: conn, up: up, h2: h2, sid: sid)
  result.wire = h2.encodeRequestHead(sid, h2HeaderList(req))
  h2AwaitHeaders(result, h2, sid)

when defined(naviHttp3):
  proc h3Turn(qc: QuicConn, sid: int64, up: UploadBody, cancel: CancelToken,
              deadline: MonoTime, bounded: bool): H3Turn =
    ## One step of an h3 exchange before each wait for the network: the next body chunk
    ## while there is room for it, and the bounds the driver does not know about.
    proc turn(): int =
      throwIfCancelled(cancel)
      result = -1
      if bounded:
        result = int((deadline - getMonoTime()).inMilliseconds)
        if result <= 0:
          raise newException(response.TimeoutError, "navi: request timed out")
      if up == nil or up.ended or up.stopped: return
      let queued = qc.uploadPending(sid)
      if queued < 0 or queued >= h3UploadWindow: return
      let chunk = up.nextChunk()
      if chunk.len > 0: qc.uploadSend(sid, chunk)
      else:
        qc.uploadFinish(sid, h2TrailerList(up.lastTrailers()))
        up.ended = true
      return 0
    turn
