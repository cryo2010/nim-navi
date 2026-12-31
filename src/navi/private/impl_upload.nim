## The request body of a `stream()` call on the async backends, or of a `request()` over
## http/1.1, sent by its own task while the response is read. `include`d by impl_common;
## shares its imports. Not a standalone module.
##
## Full duplex means neither direction may wait for the other: the task below owns the
## request side (pull a chunk, write it, wait for room), the `StreamResponse` handle
## owns the response side. They share only a `StreamUpload`, which never references the
## handle, so a handle dropped by its owner is still reclaimed (its guard stops the
## task).
##
## A body that is cut short is always visibly cut short to the server: http/1.1 closes
## the connection without the last chunk, h2 and h3 reset the stream. Only the task,
## and only after the producer reported end of body, writes the end marker.

type
  StreamSource = object
    ## What `stream` knows of a request body beyond the `Request`.
    producer: AsyncBodyProducer
    trailersAtEnd: TrailerProducer
    cancel: CancelToken
    deadline: MonoTime
    bounded: bool
    coalesce: bool

  StreamUpload = ref object
    producer: AsyncBodyProducer      ## awaited source, or
    bodyStream: BodyProducer         ## the sync one, or
    body: string                     ## a buffered body, sent in slices from `off`
    off: int
    onMux: bool                      ## a buffered body that the h2 mux has and sends, so
                                     ## that the task only waits for it
    trailers: Headers                ## known up front
    trailersAtEnd: TrailerProducer   ## asked for once the source has ended
    cancel: CancelToken
    deadline: MonoTime               ## the whole-exchange deadline; see `bounded`
    bounded: bool
    coalesce: bool      ## collect small chunks of a sync producer into one write (#299).
                        ## Not for `stream()`, whose server may answer each before the
                        ## next is made.
    pulled: bool        ## the source has been asked for a chunk: a producer cannot be
                        ## replayed from here on
    writing: bool       ## a write is under way (h1). It has its own limit, which ends the
                        ## exchange, so the read timeout does not run meanwhile.
    sent: bool          ## the whole body, end marker included, went to the transport
    ending: bool        ## the last of the request is being written: the end marker, or
                        ## the end of a body with a content-length, which has no marker
    stopped: bool       ## nobody wants the rest: response over, handle closed, or error
    err: ref CatchableError   ## what ended the upload early: the producer's own error,
                              ## the caller's cancellation, or the deadline
    pulling: Future[string]   ## the producer's pending chunk
    task: Future[void]  ## the upload, while it runs
    stream: H2Stream    ## h2 only
    movedAt: MonoTime   ## when the server last took some of the body, or the producer came
                        ## up with more of it (h1). The read timeout counts from here.

  H1Side = object
    ## The response side of an http/1.1 exchange, standing in for the `Conn` in the
    ## engine's read templates.
    conn: Conn
    up: StreamUpload    ## nil when the request body went out with the request
    readMs: int         ## `timeouts.read`, 0 = none

const uploadSliceSize = 64 * 1024   ## most of a body to write at once

proc newUpload(req: Request, source: StreamSource, onMux = false): StreamUpload =
  StreamUpload(producer: source.producer, bodyStream: req.bodyStream,
               body: if onMux: "" else: req.body, onMux: onMux,
               trailers: req.trailers, trailersAtEnd: source.trailersAtEnd,
               cancel: source.cancel, deadline: source.deadline, bounded: source.bounded,
               coalesce: source.coalesce)

proc release(up: StreamUpload) {.gcsafe, raises: [].} =
  ## The upload is over: let go of the caller's closures. One written next to the handle
  ## shares an environment with it, and a cycle through the handle's guard would never be
  ## collected (see streamguard).
  up.producer = nil
  up.bodyStream = nil
  up.trailersAtEnd = nil
  up.task = nil

proc stop(up: StreamUpload) {.gcsafe, raises: [].} =
  ## Give up on the rest of the body. The caller ends the exchange on the wire (it
  ## closes the connection or resets the stream); this only stops the task.
  if up == nil or up.stopped: return
  up.stopped = true
  if up.pulling != nil: cancelPull(up.pulling)
  if up.task == nil: up.release()      # it never ran, so nothing else will

proc unwanted(up: StreamUpload): bool =
  up.stopped or (up.stream != nil and not up.stream.uploading)

proc launch(up: StreamUpload, task: Future[void]) =
  if not task.finished: up.task = task
  spawnTask(task)

proc limited(up: StreamUpload, work: Future[void]): Future[void] {.async.} =
  ## Wait for `work`, but no longer than the token and the total timeout allow. It may be
  ## held up by the server or by the producer, with nobody reading the response, and a
  ## request that was given up must not be carried out later. On that error the caller cuts
  ## the request short on the wire, which ends `work` where it cannot be cancelled.
  if work.finished or not (up.bounded or up.cancel != nil):
    await work
    return
  proc done(): Future[bool] {.async.} =    # (`guard` has no void arm)
    await work
    return true
  let ms =                       # one more, so that the deadline is past when it is up
    if up.bounded: max((up.deadline - getMonoTime()).inMilliseconds.int, 0) + 1 else: 0
  try: discard await guard(ms, done(), up.cancel)
  except CatchableError as e:
    if up.err == nil and not up.unwanted and
       (e of TimeoutError or e of RequestCancelledError): up.err = e
    raise

proc closeExchange(conn: Conn, up: StreamUpload): Future[void] {.async.} =
  ## Close an http/1.1 connection at the end of an exchange. One whose request body is
  ## not fully out is aborted first: a write may be parked on a server that takes no more,
  ## and a graceful close would wait for it, or (chronos on kqueue) have the FIN wake the
  ## read that was just given up, which is an assertion failure in the event loop.
  if up != nil and not up.sent: shutdownConn(conn)
  await close(conn)

proc failure(up: StreamUpload): ref CatchableError =
  ## The error that ended the upload, or nil. It outranks what the response side saw
  ## (a closed connection, a reset stream), which is only its consequence.
  if up == nil: nil else: up.err

proc raiseUpload(up: StreamUpload, e: ref CatchableError) {.noreturn,
                                                           raises: [CatchableError].} =
  ## Re-raise a failure of the response side, or the upload failure that caused it. A
  ## cancellation of the caller's own await always goes through untouched.
  when declared(CancelledError):
    if e of CancelledError: raise e
  let why = if up.failure != nil: up.failure else: e
  if getCurrentException() == why:         # raised by name in its own `except`, it would
    {.cast(raises: [CatchableError]).}: raise          # come out of `again` as another type
  if up.failure != nil: raise why.again
  raise e

proc checkStopped(up: StreamUpload) =
  ## Raise if nobody wants the rest. To report the end of the body instead would have it
  ## ended properly, and the server take a part of it for the whole.
  if up.stopped: raise newException(IOError, "navi: the upload was stopped")

proc checkGivenUp(up: StreamUpload) =
  ## Raise if the token has tripped or the total timeout is up.
  throwIfCancelled(up.cancel)
  if up.bounded and (up.deadline - getMonoTime()).inMilliseconds <= 0:
    raise newException(TimeoutError, "navi: request timed out")

proc nextChunk(up: StreamUpload): Future[string] {.async.} =
  ## The next non-empty chunk, or "" at end of body. Any failure is recorded in `err`.
  up.checkStopped()
  try:
    up.checkGivenUp()
    up.pulled = true
    if up.producer != nil:
      # The producer is a bare closure (no chronos raises annotation); navi's contract
      # is that it raises at most CatchableError.
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          up.pulling = up.producer()
          result = await up.pulling
      up.pulling = nil
    elif up.bodyStream != nil:
      {.cast(gcsafe).}: result = up.bodyStream()
    elif up.off < up.body.len:
      # (`substr` copies in bulk, a slice byte by byte)
      result = up.body.substr(up.off, up.off + uploadSliceSize - 1)
      up.off += result.len
    # Once more: a producer may answer its cancellation with "", or have run past the
    # deadline, and that is not the end of the body.
    up.checkStopped()
    up.checkGivenUp()
  except CatchableError as e:
    up.pulling = nil
    if not up.unwanted:
      when declared(CancelledError):
        # By `limited`, or the producer's own await was cancelled and not this exchange.
        # Passing that on as a CancelledError would tell the caller that its read had been
        # cancelled.
        if e of CancelledError:
          try: up.checkGivenUp()
          except CatchableError as why:
            up.err = why
            raise why
          up.err = newException(IOError, "navi: the request body producer was cancelled", e)
          raise up.err
      up.err = e
    raise

proc recvBounded(h: H1Side): Future[string] {.async.} =
  ## `recvSome` while the request body is still going out. `timeouts.read` is there to
  ## notice a silent server, so a wait counts only if the server was the one waited for:
  ## not while the producer has yet to come up with a chunk, nor while the server was
  ## taking the body. One that stops taking it is noticed by the write, whose end of the
  ## connection can be seen here before the upload has said why.
  template checked(data: string): string =
    let chunk = data
    if chunk.len == 0 and h.conn.peerStalled:
      raise newException(TimeoutError, writeTimeoutMsg(h.readMs))
    chunk
  var since = getMonoTime()
  while not (h.up.sent or h.up.stopped):
    if h.up.pulling != nil or h.up.writing: since = getMonoTime()
    elif h.up.movedAt > since: since = h.up.movedAt
    let left = h.readMs - (getMonoTime() - since).inMilliseconds.int
    if left <= 0:
      raise newException(TimeoutError, "navi: read timed out after " & $h.readMs & " ms")
    let got = await recvWithin(h.conn, left)
    if not got.timedOut: return checked(got.data)
  return checked(await recvSome(h.conn))

proc recvSome(h: H1Side): Future[string] =
  if h.up == nil or h.up.sent or h.up.stopped or h.readMs <= 0: recvSome(h.conn)
  else: recvBounded(h)

proc decodePause(h: H1Side): Future[void] = fairYield()
  ## Between two steps of decoding, which can go on for long without a read.

proc closedCleanly(h: H1Side): bool = closedCleanly(h.conn)

proc lastTrailers(up: StreamUpload): Headers {.gcsafe, raises: [CatchableError].} =
  ## The trailers to send, now that the body has ended.
  up.checkStopped()                    # (it no longer has `trailersAtEnd` either)
  result = up.trailers
  if up.trailersAtEnd == nil: return
  try:
    var late: Headers
    {.cast(gcsafe).}: late = up.trailersAtEnd()
    validateTrailers(late)             # CR/LF injection: `validateRequest` ran long ago
    up.checkGivenUp()                  # the body must not be ended after that
    for (k, v) in late.pairs: result.add(k, v)
  except CatchableError as e:
    up.err = e
    raise

proc h1Send(conn: Conn, up: StreamUpload, chunked: bool) {.async.} =
  ## Send the body on an http/1.1 connection, coalescing small chunks (#299) but never
  ## holding one back while the producer makes the next: the peer may be waiting for it.
  ## A sync producer cannot say whether its next chunk is ready, so each goes out alone
  ## unless the caller says that nobody waits for it (`coalesce`).
  var pending = ""
  template write(data: string) =
    up.writing = true
    try: await sendAll(conn, data)
    finally: up.writing = false
  template flush() =
    # In slices, whatever size the producer deals in: each write done is a sign that the
    # server is taking the body, which `recvBounded` looks for.
    var at = 0
    while at < pending.len and not up.stopped:
      let n = min(uploadSliceSize, pending.len - at)
      let slice = if n == pending.len: move(pending) else: pending.substr(at, at + n - 1)
      at += n
      write(if chunked: encodeChunk(slice) else: slice)
      up.movedAt = getMonoTime()
    pending.setLen(0)
  while not up.stopped:
    let pull = up.nextChunk()
    if not pull.finished: flush()
    let chunk = await pull
    up.movedAt = getMonoTime()
    if up.stopped: return                    # the connection is no longer ours
    if chunk.len == 0:
      var tail = if chunked: encodeChunk(pending) else: pending
      if chunked: tail.add finalChunk(up.lastTrailers())
      up.ending = true
      if tail.len > 0: write(tail)
      up.sent = true
      return
    if pending.len + chunk.len > h1CoalesceSize: flush()
    pending.add chunk
    if not chunked and up.off == up.body.len: up.ending = true
    if pending.len >= h1CoalesceSize or (up.bodyStream != nil and not up.coalesce): flush()

proc h1Upload(conn: Conn, up: StreamUpload, chunked: bool) {.async.} =
  ## The task that sends the body on an http/1.1 connection.
  try: await up.limited(h1Send(conn, up, chunked))
  except CatchableError as e:
    # A failed write is the reader's to report: the server may have answered early and
    # closed, and its response is still readable. Anything else, a server that takes
    # nothing for `timeouts.read` included, ends the exchange now;
    # shutting the connection down without the last chunk is what tells the server, and
    # it wakes a parked read, which then raises `up.err`.
    if up.stopped: return
    if up.err == nil and e of TimeoutError: up.err = e
    up.stop()
    if up.err != nil: shutdownConn(conn)
  finally: up.release()

proc h1OpenDuplex(conn: Conn, req: Request, up: StreamUpload, readMs: int,
                  streaming: bool): Future[H1Parser] {.async.} =
  ## Send a request, and read up to the end of the response headers while its body goes
  ## out. `up` is nil when the body, if any, fits into one write with the head (see
  ## `h1NeedsUpload`). Raises `KeepAliveRaceError` if the connection ends without a
  ## response.
  let produced = up != nil and (up.producer != nil or up.bodyStream != nil or
                                up.trailersAtEnd != nil)
  let chunked = produced or req.trailers.len > 0
  let expectMs = h1ExpectMs(req, produced)
  var parser = initH1Parser(streaming, req.verb == HEAD,   # HEAD: the answer has no body
                            req.headers.asksToClose)
  var head = serializeHead(req, chunked, expectMs > 0, conn.proxyAuth)
  if up == nil: head.add req.body
  var sendErr: ref CatchableError
  var hungUp = false
  try: await sendAll(conn, head)
  except CatchableError as e:
    raiseCancellation(e)
    throwIfCancelled(req.abort)
    if e of TimeoutError: raise        # the peer stalled; that is no keep-alive race
    sendErr = e                        # it may have answered all the same: read on
  # Not in the `try`: reading on after an answer that the parser refused never ends.
  if sendErr == nil and expectMs > 0: hungUp = h1AwaitExpect(conn, parser, expectMs)
  if hungUp: raiseUnanswered(parser)   # (the producer is untouched, for a replay)
  if sendErr != nil or parser.headersReady or parser.finished:
    # A FINAL status instead of the 100 (413, 401, 417, ...): the server does not want the
    # body, so it never gets it. It may still wait for it, and would take the next request
    # on this connection for it, so the connection is retired (`markBodySkipped`). A 417
    # is an ordinary response, not a reason to send the request again without the field:
    # `expectContinueMs = 0` is for a server that rejects it.
    stop(up)
  elif up != nil:
    # Either the 100 came, or nothing did in time, and then a client SHOULD send the body
    # all the same (RFC 9110 10.1.1). A late 100 is just an interim to the parser.
    up.launch(h1Upload(conn, up, chunked))
  let side = H1Side(conn: conn, up: up, readMs: readMs)
  while not parser.headersReady and not parser.finished:
    let chunk = await recvSome(side)
    if chunk.len == 0: parser.eof(); break
    parser.feed(chunk)
  if sendErr != nil or (up != nil and up.stopped): parser.markBodySkipped()
  if not parser.headersReady and not parser.finished:
    if up.failure != nil: raise up.failure.again
    raiseUnanswered(parser, sendErr)
  return parser

const lastWriteMs = 1_000
  ## How long a response that has ended waits for the last write of its request.

proc settle(up: StreamUpload, patience = lastWriteMs): Future[bool] {.async.} =
  ## The response has ended: end the upload with it. True when the whole request went
  ## out, so an http/1.1 connection may be reused; false leaves it with a request cut
  ## short, which only closing it can end.
  ##
  ## The write of the last bytes can be reported done well after the response they
  ## provoked (Windows completes the two in either order), so one in flight is waited
  ## for. It is not done within `patience` only if the server answered without reading
  ## the whole request, and then the request did not go out.
  if up == nil: return true
  if up.ending and not up.sent and up.task != nil:
    discard await up.task.settlesWithin(patience)
  stop(up)
  return up.sent

proc h2Send(mux: H2Mux, up: StreamUpload) {.async.} =
  if not up.onMux:
    await mux.uploadBody(up.stream,
      proc(): Future[string] = up.nextChunk(),
      proc(): seq[(string, string)] {.gcsafe, raises: [CatchableError].} =
        h2TrailerList(up.lastTrailers()))
  let written = await mux.requestWritten(up.stream)
  if written and not up.stopped: up.sent = true

proc h2Upload(mux: H2Mux, up: StreamUpload) {.async.} =
  ## The task that sends the body on an h2 stream. A failed upload drops the stream: RST_STREAM tells
  ## the server, and the woken reader raises `up.err`. One that failed after the server
  ## had finished its answer changes nothing: that answer is complete, and is delivered.
  try: await up.limited(h2Send(mux, up))
  except CatchableError:
    if up.stopped or up.err == nil: up.stop()
    elif up.stream.uploading:
      up.stop()
      mux.dropStream(up.stream)
    else: up.err = nil
  finally: up.release()

proc h2OpenDuplex(mux: H2Mux, req: Request, up: StreamUpload,
                  cap: int): Future[H2Stream] {.async.} =
  ## Send a request on a stream of a shared h2 connection, and wait for the response
  ## headers while its body goes out. A body that is there (`up` is nil, or `onMux`) is the
  ## mux's to send. If this fails, the stream is dropped.
  throwIfCancelled(req.abort)
  let stream =
    if up == nil or up.onMux: mux.openRequest(h2HeaderList(req), req.body, h2TrailerList(req), cap = cap)
    else: mux.openRequest(h2HeaderList(req), "", produced = true, cap = cap)
  if up != nil:
    up.stream = stream
    up.launch(h2Upload(mux, up))
  let hook = if up == nil: 0 else: onAbort(req.abort, stop(up))
  defer: req.abort.disarmHook(hook)
  try:
    await mux.awaitHeaders(stream, req.abort)
  except CatchableError as e:
    stop(up)
    raiseUpload(up, e)
  return stream

when defined(naviHttp3):
  proc h3Send(qc: QuicConn, sid: int64, up: StreamUpload) {.async.} =
    ## Send the body on an h3 stream, with at most `h3UploadWindow` bytes in the driver.
    while not up.stopped and qc.uploading(sid):
      if qc.uploadPending(sid) >= h3UploadWindow:
        await qc.awaitUploadProgress(sid)
        continue
      await fairYield()                # nothing else here parks if the producer does not
      if up.stopped or not qc.uploading(sid): return
      let pull = up.nextChunk()
      if not pull.finished: qc.holdReads(sid, true)
      let chunk = await pull
      qc.holdReads(sid, false)
      if up.stopped or not qc.uploading(sid): return
      if chunk.len > 0:
        qc.uploadSend(sid, chunk)
        continue
      qc.uploadFinish(sid, h2TrailerList(up.lastTrailers()))
      while qc.uploading(sid) and not qc.uploadSent(sid):
        await qc.awaitUploadProgress(sid)
      if qc.uploadSent(sid): up.sent = true
      return

  proc h3Upload(qc: QuicConn, sid: int64, up: StreamUpload) {.async.} =
    ## The task that sends the body on an h3 stream.
    ## A failed upload frees the stream: RESET_STREAM tells the server, and the woken
    ## reader raises `up.err`. As on h2, not once the server has finished its answer.
    try: await up.limited(h3Send(qc, sid, up))
    except CatchableError:
      if up.stopped or up.err == nil: up.stop()
      elif qc.uploading(sid):
        up.stop()
        qc.freeStream(sid)
      else: up.err = nil
    finally: up.release()
