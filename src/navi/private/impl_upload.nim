## The request body of a `stream()` call on the async backends, sent by its own task
## while the response is read. `include`d by impl_common before impl_stream; shares its
## imports. Not a standalone module.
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

  StreamUpload = ref object
    producer: AsyncBodyProducer      ## awaited source, or
    bodyStream: BodyProducer         ## the sync one, or
    body: string                     ## a buffered body, sent in slices from `off`
    off: int
    trailers: Headers                ## known up front
    trailersAtEnd: TrailerProducer   ## asked for once the source has ended
    cancel: CancelToken
    deadline: MonoTime               ## the whole-exchange deadline; see `bounded`
    bounded: bool
    pulled: bool        ## the source has been asked for a chunk: a producer cannot be
                        ## replayed from here on
    sent: bool          ## the whole body, end marker included, went to the transport
                        ## (h1 and h3; an h2 stream knows by itself)
    ending: bool        ## the last of the request is being written: the end marker, or
                        ## the end of a body with a content-length, which has no marker
    stopped: bool       ## nobody wants the rest: response over, handle closed, or error
    err: ref CatchableError   ## what ended the upload early: the producer's own error,
                              ## the caller's cancellation, or the deadline
    pulling: Future[string]   ## the producer's pending chunk
    task: Future[void]  ## h1: the upload, while it runs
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

proc newUpload(req: Request, source: StreamSource): StreamUpload =
  StreamUpload(producer: source.producer, bodyStream: req.bodyStream, body: req.body,
               trailers: req.trailers, trailersAtEnd: source.trailersAtEnd,
               cancel: source.cancel, deadline: source.deadline, bounded: source.bounded)

proc stop(up: StreamUpload) {.gcsafe, raises: [].} =
  ## Give up on the rest of the body. The caller ends the exchange on the wire (it
  ## closes the connection or resets the stream); this only stops the task.
  if up == nil or up.stopped: return
  up.stopped = true
  if up.pulling != nil: cancelPull(up.pulling)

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

proc release(up: StreamUpload) =
  ## The upload is over: let go of the caller's closures. One written next to the handle
  ## shares an environment with it, and a cycle through the handle's guard would never be
  ## collected (see streamguard).
  up.producer = nil
  up.bodyStream = nil
  up.trailersAtEnd = nil
  up.task = nil

proc unwanted(up: StreamUpload): bool =
  up.stopped or (up.stream != nil and not up.stream.uploading)

proc nextChunk(up: StreamUpload): Future[string] {.async.} =
  ## The next non-empty chunk, or "" at end of body. Any failure is recorded in `err`.
  if up.stopped: return ""
  try:
    throwIfCancelled(up.cancel)
    if up.bounded and (up.deadline - getMonoTime()).inMilliseconds <= 0:
      raise newException(TimeoutError, "navi: request timed out")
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
      result = up.body[up.off ..< min(up.off + uploadSliceSize, up.body.len)]
      up.off += result.len
  except CatchableError as e:
    up.pulling = nil
    if not up.unwanted:
      when declared(CancelledError):
        # The producer's own await was cancelled, not this exchange. Passing it on as a
        # CancelledError would tell the caller that its read had been cancelled.
        if e of CancelledError:
          up.err = newException(IOError, "navi: the request body producer was cancelled", e)
          raise up.err
      up.err = e
    raise

proc recvBounded(h: H1Side): Future[string] {.async.} =
  ## `recvSome` while the request body is still going out. `timeouts.read` is there to
  ## notice a silent server, so a wait counts only if the server was the one waited for:
  ## not while the producer has yet to come up with a chunk, nor while the server was
  ## taking the body.
  var since = getMonoTime()
  while not (h.up.sent or h.up.stopped):
    if h.up.pulling != nil: since = getMonoTime()
    elif h.up.movedAt > since: since = h.up.movedAt
    let left = h.readMs - (getMonoTime() - since).inMilliseconds.int
    if left <= 0:
      raise newException(TimeoutError, "navi: read timed out after " & $h.readMs & " ms")
    let got = await recvWithin(h.conn, left)
    if not got.timedOut: return got.data
  return await recvSome(h.conn)

proc recvSome(h: H1Side): Future[string] =
  if h.up == nil or h.up.sent or h.up.stopped or h.readMs <= 0: recvSome(h.conn)
  else: recvBounded(h)

proc closedCleanly(h: H1Side): bool = closedCleanly(h.conn)

proc lastTrailers(up: StreamUpload): Headers {.gcsafe, raises: [CatchableError].} =
  ## The trailers to send, now that the body has ended.
  result = up.trailers
  if up.trailersAtEnd == nil: return
  try:
    var late: Headers
    {.cast(gcsafe).}: late = up.trailersAtEnd()
    validateTrailers(late)             # CR/LF injection: `validateRequest` ran long ago
    for (k, v) in late.pairs: result.add(k, v)
  except CatchableError as e:
    up.err = e
    raise

proc h1Upload(conn: Conn, up: StreamUpload, chunked: bool) {.async.} =
  ## Send the body on an http/1.1 connection, coalescing small chunks (#299) but never
  ## holding one back while the producer makes the next: the peer may be waiting for it.
  ## A sync producer cannot say whether its next chunk is ready, so each goes out alone.
  var pending = ""
  template flush() =
    # In slices, whatever size the producer deals in: each write done is a sign that the
    # server is taking the body, which `recvBounded` looks for.
    var at = 0
    while at < pending.len and not up.stopped:
      let n = min(uploadSliceSize, pending.len - at)
      let slice = if n == pending.len: move(pending) else: pending[at ..< at + n]
      at += n
      await sendAll(conn, if chunked: encodeChunk(slice) else: slice)
      up.movedAt = getMonoTime()
    pending.setLen(0)
  try:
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
        if tail.len > 0: await sendAll(conn, tail)
        up.sent = true
        return
      if pending.len + chunk.len > h1CoalesceSize: flush()
      pending.add chunk
      if not chunked and up.off == up.body.len: up.ending = true
      if pending.len >= h1CoalesceSize or up.bodyStream != nil: flush()
  except CatchableError as e:
    # A failed write is the reader's to report: the server may have answered early and
    # closed, and its response is still readable. Anything else, a server that takes
    # nothing for `timeouts.read` included, ends the exchange now;
    # shutting the connection down without the last chunk is what tells the server, and
    # it wakes a parked read, which then raises `up.err`.
    if up.stopped: return
    if up.err == nil and e of TimeoutError: up.err = e
    if up.err != nil: shutdownConn(conn)
    else: up.stop()
  finally: up.release()

proc h2Upload(mux: H2Mux, up: StreamUpload) {.async.} =
  ## Send the body on an h2 stream. A failed upload drops the stream: RST_STREAM tells
  ## the server, and the woken reader raises `up.err`. One that failed after the server
  ## had finished its answer changes nothing: that answer is complete, and is delivered.
  try:
    await mux.uploadBody(up.stream,
      proc(): Future[string] = up.nextChunk(),
      proc(): seq[(string, string)] {.gcsafe, raises: [CatchableError].} =
        h2TrailerList(up.lastTrailers()))
  except CatchableError:
    if up.stopped or up.err == nil: up.stop()
    elif up.stream.uploading: mux.dropStream(up.stream)
    else: up.err = nil
  finally: up.release()

when defined(naviHttp3):
  proc h3Upload(qc: QuicConn, sid: int64, up: StreamUpload) {.async.} =
    ## Send the body on an h3 stream, with at most `h3UploadWindow` bytes in the driver.
    ## A failed upload frees the stream: RESET_STREAM tells the server, and the woken
    ## reader raises `up.err`. As on h2, not once the server has finished its answer.
    try:
      while not up.stopped and qc.uploading(sid):
        if qc.uploadPending(sid) >= h3UploadWindow:
          await qc.awaitUploadProgress(sid)
          continue
        let chunk = await up.nextChunk()
        if up.stopped or not qc.uploading(sid): return
        if chunk.len > 0:
          qc.uploadSend(sid, chunk)
          continue
        qc.uploadFinish(sid, h2TrailerList(up.lastTrailers()))
        while qc.uploading(sid) and not qc.uploadSent(sid):
          await qc.awaitUploadProgress(sid)
        if qc.uploadSent(sid): up.sent = true
        return
    except CatchableError:
      if up.stopped or up.err == nil: up.stop()
      elif qc.uploading(sid): qc.freeStream(sid)
      else: up.err = nil
    finally: up.release()
