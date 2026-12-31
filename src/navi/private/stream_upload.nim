## How the sync client sends a request: while it reads the response. `include`d by
## navi.nim before sync_transport and stream_download; shares its imports. Not a
## standalone module.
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
    staged: bool     ## (h2) the H2Conn has all of it, and may still wait for the window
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
    sendErr: ref CatchableError  ## a write failed. What the server sent before it closed
                         ## is still worth reading, so only the write side is given up.

const uploadSliceSize = 64 * 1024   ## write size for a buffered body
const maxQueuedControl = 1024 * 1024
  ## Most control-frame bytes to hold for a peer that does not read them. Our own frames
  ## come nowhere near it; the answers to a flood of PING or SETTINGS would, without end.

proc newUpload(req: Request, trailersAtEnd: TrailerProducer = nil,
               cancel: CancelToken = nil): UploadBody =
  UploadBody(bodyStream: req.bodyStream, body: req.body, trailers: req.trailers,
             trailersAtEnd: trailersAtEnd, cancel: cancel)

proc checkStopped(up: UploadBody) =
  ## Raise if the source, which was just called, has closed the handle of the response.
  if up.stopped: raise newException(IOError, "navi: the upload was stopped")

proc nextChunk(up: UploadBody): string =
  ## The next non-empty chunk, or "" at end of body.
  throwIfCancelled(up.cancel)
  up.pulled = true
  if up.bodyStream != nil:
    {.cast(gcsafe).}:
      holdingDefects: result = up.bodyStream()
  elif up.off < up.body.len:
    result = up.body.substr(up.off, up.off + uploadSliceSize - 1)   # (a slice copies
                                                                     # byte by byte)
    up.off += result.len
  up.checkStopped()
  throwIfCancelled(up.cancel)          # not the end of the body, if the producer did it

proc lastTrailers(up: UploadBody): Headers =
  ## The trailers to send, now that the body has ended.
  result = up.trailers
  if up.trailersAtEnd == nil: return
  var late: Headers
  holdingDefects: late = up.trailersAtEnd()
  up.checkStopped()
  validateTrailers(late)               # CR/LF injection: `validateRequest` ran long ago
  throwIfCancelled(up.cancel)
  for (k, v) in late.pairs: result.add(k, v)

proc release(up: UploadBody) =
  ## Nothing more is asked of the caller's closures: let go of them. One that refers to the
  ## handle of the response would keep it alive, connection and all.
  up.bodyStream = nil
  up.trailersAtEnd = nil

proc broken(d: Duplex): bool = d.sendErr != nil

proc plain(d: Duplex): bool =
  ## Whether the body goes on the wire as it is, so that it can be written from where it
  ## lies: a buffered one with a content-length.
  d.h2 == nil and not d.chunked

proc pending(d: Duplex): bool =
  ## Whether bytes are waiting to be written.
  d.off < d.wire.len or (d.plain and not d.up.stopped and not d.broken and
                         d.up.off < d.up.body.len)

proc uploading(d: Duplex): bool =
  ## Whether the body is still wanted and has more to come.
  not (d.up.ended or d.up.staged or d.up.stopped or d.broken) and
    (d.h2 == nil or not d.h2.streamDone(d.sid))

proc sent(d: Duplex): bool = d.up.ended and not d.pending and not d.broken
  ## Whether the whole request, end marker included, was written.

proc noteReleased(d: Duplex) =
  ## (h2) Everything is staged: note when the window has let the last of it out.
  if d.up.staged and d.h2.sendComplete(d.sid): d.up.ended = true

proc queueNext(d: Duplex) =
  ## Ask the source for its next chunk and queue it, or the end of the body. One chunk at a
  ## time: there is no telling how long the producer takes for the next, and meanwhile the
  ## server would get nothing, nor be heard (#627).
  let chunk = d.up.nextChunk()
  let last = chunk.len == 0
  let trailers = if last: d.up.lastTrailers() else: Headers()
  if last:
    d.conn.checkDeadline()             # the producer may have run past it
    d.up.release()
  if d.h2 != nil:
    if chunk.len > 0: d.wire.add d.h2.queueSend(d.sid, chunk)
    if last:
      d.wire.add d.h2.finishSend(d.sid, h2TrailerList(trailers))
      d.up.staged = true
      d.noteReleased()
  else:
    d.wire.addChunk(chunk)
    if last:
      d.wire.add finalChunk(trailers)
      d.up.ended = true

proc flushSome(d: Duplex): bool =
  ## Write what goes out without waiting, `uploadSliceSize` at most. Whether anything did.
  var sent = 0
  while d.pending and sent < uploadSliceSize:
    let fromBody = d.off == d.wire.len
    var n = 0
    try: n = if fromBody: d.conn.trySend(d.up.body, d.up.off)
             else: d.conn.trySend(d.wire, d.off)
    except IOError, OSError:
      d.sendErr = (ref CatchableError)(getCurrentException())
      d.wire.setLen(0)
      d.off = 0
      return sent > 0
    if n == 0: break
    sent += n
    if fromBody: d.up.off += n
    else: d.off += n
    if d.off == d.wire.len:
      d.wire.setLen(0)
      d.off = 0
      d.control = 0
    # A body with a content-length has no end marker: the server may answer right after
    # its last byte.
    if d.plain and d.wire.len == 0 and d.up.off == d.up.body.len: d.up.ended = true
  sent > 0

proc sendAll(d: Duplex, data: string) =
  ## Queue control frames, and body the peer's flow control has released. Written by the
  ## next `recvSome`, since writing them here could wait on a peer that waits on us.
  if d.h2 != nil: d.noteReleased()
  if d.broken: return
  d.wire.add data
  d.control += data.len
  for (_, n) in dataFrameLens(data): d.control -= 9 + n
  if d.control > maxQueuedControl:
    raise newException(IOError,
      "navi: http/2 peer sends control frames without reading the answers")

proc recvSome(d: Duplex): string =
  ## The next bytes of the response, sending the request body meanwhile.
  var limit = d.conn.startStall()
  while d.pending or d.uploading:
    d.conn.checkDeadline()
    throwIfCancelled(d.up.cancel)
    if not d.pending and (d.h2 == nil or d.h2.sendDrained(d.sid)):
      let produced = d.up.bodyStream != nil
      d.queueNext()
      if produced:
        # The server may have answered while the producer was at work. Read that before
        # writing again: if it has closed too, the write draws a reset, and a reset can
        # take an answer that nobody has read (on Windows it does).
        let got = d.conn.tryRecv()
        if not got.blocked: return got.data
      limit = d.conn.startStall()        # the producer's time is not the server's
    let moved = d.flushSome()
    if moved: limit = d.conn.startStall()
    if not (d.pending or d.uploading): break     # it is all out: only the answer is left
    let got = d.conn.tryRecv()
    if not got.blocked: return got.data
    if not moved and not d.broken: d.conn.waitEither(limit, write = d.pending)
  d.conn.recvSome()

proc decodePause(d: Duplex) =
  ## Between two steps of decoding, which can go on for long without a read.
  d.conn.checkDeadline()
  throwIfCancelled(d.up.cancel)

proc closedCleanly(d: Duplex): bool = d.conn.closedCleanly()

proc finish(d: Duplex): bool =
  ## The response has ended: end the upload with it. True when the connection has nothing
  ## of this exchange left to write, so it may carry another request.
  d.up.stopped = true
  d.up.release()
  if d.h2 != nil or d.up.ended:        # else this connection is done for in any case
    while d.flushSome(): discard
  not d.pending and not d.broken

proc h1OpenDuplex(conn: Conn, req: Request, up: UploadBody, streaming: bool,
                  parser: var H1Parser): Duplex =
  ## Send a request, and read up to the end of the response headers while its body goes
  ## out. Raises `KeepAliveRaceError` if the connection ends without a response.
  let produced = up.bodyStream != nil or up.trailersAtEnd != nil
  result = Duplex(conn: conn, up: up, chunked: produced or req.trailers.len > 0)
  let expectMs = h1ExpectMs(req, produced)
  parser = initH1Parser(streaming, req.verb == HEAD,    # HEAD: the answer has no body
                        req.headers.asksToClose)
  result.wire = serializeHead(req, result.chunked, expectMs > 0, conn.proxyAuth)
  if not h1NeedsUpload(req, produced):
    result.wire.add req.body
    up.off = up.body.len
  if expectMs > 0:
    let head = move result.wire
    var hungUp = false
    try:
      conn.sendAll(head)
      hungUp = h1AwaitExpect(conn, parser, expectMs)
    except TimeoutError: raise         # the peer stalled; that is no keep-alive race
    except IOError, OSError:
      result.sendErr = (ref CatchableError)(getCurrentException())
    if hungUp: raiseUnanswered(parser)     # (the producer is untouched, for a replay)
    # A FINAL status instead of the 100 (413, 401, 417, ...): the server does not want the
    # body, so it never gets it. It may still wait for it, and would take the next request
    # on this connection for it: `finish` is false then, which retires the connection. A
    # 417 is an ordinary response, not a reason to send the request again without the
    # field: `expectContinueMs = 0` is for a server that rejects it.
    up.stopped = parser.refusesBody
    if up.stopped: up.release()
    # Otherwise the 100 came, or nothing did in time, and then a client SHOULD send the
    # body all the same (RFC 9110 10.1.1). A late 100 is just an interim to the parser.
  while not parser.headersReady and not parser.finished:
    let chunk = result.recvSome()
    if chunk.len == 0: parser.eof(); break
    parser.feed(chunk)
  if not parser.headersReady and not parser.finished:
    raiseUnanswered(parser, result.sendErr)

proc h2OpenDuplex(conn: Conn, h2: H2Conn, req: Request, up: UploadBody,
                  cap: int): Duplex =
  ## `h1OpenDuplex` for a new stream of an h2 connection. `cap` is this requester's
  ## `maxResponseBytes`: a pooled h2 connection outlives the request that opened it and is
  ## shared with callers configured differently (an `sse()` stream runs with the cap off,
  ## #466), so the cap belongs to the stream.
  let sid = h2.openStream()
  h2.setStreamMaxBody(sid, max(cap, 0))
  result = Duplex(conn: conn, up: up, h2: h2, sid: sid)
  if up.bodyStream == nil and up.trailersAtEnd == nil and req.body.len <= h1CoalesceSize:
    result.wire = h2.encodeRequest(sid, h2HeaderList(req), req.body, h2TrailerList(req))
    up.staged = true                   # (what the window withholds, `feed` releases)
    result.noteReleased()
  else: result.wire = h2.encodeRequestHead(sid, h2HeaderList(req))
  h2AwaitHeaders(result, h2, sid)

proc h1Discard(d: Duplex, parser: var H1Parser): bool =
  ## Drop the body of a response that is `superseded`. Whether the connection is fit for
  ## another request.
  if d.sent: h1DiscardBody(d.conn, parser) else: false

proc h2Discard(d: Duplex) =
  ## Drop the body of a response that is `superseded`, and end its stream: with its last
  ## frames if they come soon, else with a reset.
  if d.sent and not d.h2.streamDone(d.sid) and d.h2.skim(d.sid, maxDiscardBytes):
    let ends = deadlineAfter(discardMs)
    try:
      while not d.h2.streamDone(d.sid):
        let got = d.conn.recvWithin(remainingMs(ends))
        if got.timedOut: break
        if got.data.len == 0: raise newException(IOError, h2TruncatedErr)
        d.sendAll(d.h2.feed(got.data))
        discard d.flushSome()
    except TimeoutError: raise         # it was the time of the request that ran out
    except CatchableError as e: d.sendErr = e        # `finish` retires the connection
  if d.h2.streamDone(d.sid): discard d.h2.takeResponse(d.sid)
  else: d.sendAll(d.h2.resetStream(d.sid))

when defined(naviHttp3):
  proc h3Turn(qc: QuicConn, sid: int64, up: UploadBody, cancel: CancelToken,
              deadline: MonoTime, bounded: bool): H3Turn =
    ## One step of an h3 exchange before each wait for the network: the next body chunk
    ## while there is room for it, and the bounds the driver does not know about.
    proc left(): int =
      result = -1
      if bounded:
        result = int((deadline - getMonoTime()).inMilliseconds)
        if result <= 0:
          raise newException(response.TimeoutError, "navi: request timed out")
    proc turn(): int =
      throwIfCancelled(cancel)
      result = left()
      if up == nil or up.ended or up.stopped: return
      let queued = qc.uploadPending(sid)
      if queued < 0 or queued >= h3UploadWindow: return
      let chunk = try: up.nextChunk()
                  except CatchableError as e:
                    e.markBodyFailure()
                    raise
      if chunk.len > 0: qc.uploadSend(sid, chunk)
      else:
        # (If the producer has run past the deadline, `pump` raises before this goes out.)
        qc.uploadFinish(sid, h2TrailerList(up.lastTrailers()))
        up.release()
        up.ended = true
      return 0
    turn
