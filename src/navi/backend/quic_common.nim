## Shared HTTP/3 stream bookkeeping, `include`d by both `quic_async.nim`
## (asyncdispatch) and `quic_chronos.nim` (chronos) at the END of each file. The
## request/stream/tunnel logic here is identical across the two backends; only the
## fd-readiness core -- `wake`, `step`, `reader`, `waitProgress`, and `openConn*` --
## genuinely differs (asyncdispatch's `addRead`/`sleepAsync` vs chronos's
## `addReader2`/`setTimer`), so each includer defines those ABOVE the include, along with
## its own `QuicConn` object type (aliased to the public `QuicConnAsync` /
## `QuicConnChronos`). This fragment refers to the connection only as `QuicConn` and
## calls `wake` / `waitProgress`, which resolve to the includer's definitions.
##
## Not a standalone module: it references symbols the includer defines/imports, so
## do not `nim check` it directly.

proc lost(qc: QuicConn, E: typedesc, msg: string): ref CatchableError =
  ## What a request ends with whose connection is gone: `E`, by which the caller decides
  ## whether it may be sent again, unless the client is closed.
  if qc.clientClosed: closedError() else: newException(E, msg)

proc limitReads*(qc: QuicConn, sid: int64, readMs: int) =
  ## Bound every wait for the response of `sid` by `readMs`, 0 for not at all.
  if readMs > 0 and sid >= 0: qc.limits[sid] = H3ReadLimit(ms: readMs)

proc startWait(qc: QuicConn, sid: int64) =
  if qc.limits.len == 0: return
  qc.limits.withValue(sid, l):
    l.waiting = true
    l.since = getMonoTime()
    l.moved = if qc.c == nil: 0'u64 else: navi_h3_stream_moved(qc.c, sid)

proc endWait(qc: QuicConn, sid: int64) =
  if qc.limits.len == 0: return
  qc.limits.withValue(sid, l): l.waiting = false

proc holdReads*(qc: QuicConn, sid: int64, held: bool) =
  ## While `held`, the server is not the one that is waited for.
  if qc.limits.len == 0: return
  qc.limits.withValue(sid, l):
    l.held = held
    l.since = getMonoTime()

proc checkExpired(qc: QuicConn, sid: int64) =
  if qc.limits.len == 0: return
  qc.limits.withValue(sid, l):
    if l.expired: raise newException(response.TimeoutError, readTimeoutMsg(l.ms))

proc usable*(qc: QuicConn): bool =
  ## Whether a new request may go on this connection: it is up, its server has not sent a
  ## GOAWAY, and it is not `silent`.
  qc.alive and not qc.silent and navi_h3_accepts(qc.c) != 0

proc report*(qc: QuicConn, cache: AltSvcCache, host: string, port: int, failed: bool) =
  qc.standing.report(qc.c, cache, host, port, qc.endpoint, failed)

proc answered*(qc: QuicConn): bool =
  ## Whether the server has begun to answer a request on it.
  qc.standing.look(qc.c)
  qc.standing.answered

proc settled*(qc: QuicConn): Future[void] {.async.} =
  ## Wait until no body producer of this connection runs. One that starts a request in turn
  ## would open its stream in the middle of a packet, which ngtcp2 forbids.
  while qc.alive and navi_h3_writing(qc.c) != 0:
    dec qc.sendKey
    await qc.waitProgress(sendKeys + qc.sendKey)

proc handOut*(qc: QuicConn) = qc.idleSince = deadlineAfter(handoutMs)
  ## Somebody is about to start a request on the connection.

proc idleMs*(qc: QuicConn): int =
  ## For how long nobody has used the connection: neither waited for anything on it nor
  ## been handed it (`handOut`, which has to come first).
  if qc.unread.len == 0: int((getMonoTime() - qc.idleSince).inMilliseconds) else: 0

proc retire*(qc: QuicConn, store: RootRef): Future[void] {.async.} =
  ## Let the requests on a connection that gets no new ones finish, then close it, or
  ## close it with the client that `store` belongs to. Ends when it is closed.
  if qc.retiring or not qc.alive: return
  qc.retiring = true
  let hook = onClose(store, proc() {.gcsafe, raises: [].} =
    if qc.alive:
      qc.clientClosed = true
      qc.alive = false
      {.cast(raises: []).}: wake(qc))
  if qc.unread.len == 0:
    qc.alive = false
    wake(qc)
  await qc.readerDone
  forget(store, hook)
  if qc.clientClosed: qc.freeDriver()

proc givenUp(qc: QuicConn): proc() {.closure, gcsafe, raises: [CatchableError].} =
  ## For `H3PullEnv`. The token and the timeouts are seen to by the caller's producer (see
  ## `GiveUp`). Made here, so that it does not hold the frame of the request.
  result = proc() {.gcsafe, raises: [CatchableError].} =
    if not qc.alive: raise qc.lost(QuicSubmittedError, "navi HTTP/3 connection closed")

proc requestOnConn*(qc: QuicConn, verb, path: string,
                    headers: seq[(string, string)], body: string,
                    producer: proc(): string {.closure, raises: [CatchableError].} = nil,
                    trailers: seq[(string, string)] = @[],
                    abort: CancelToken = nil, readMs = 0, maxBody = 0,
                    superseded: Superseded = nil):
                    Future[ref Http3Response] {.async.} =
  ## Run one buffered HTTP/3 request on the shared connection, concurrently with
  ## others. Awaits the whole response, a `ref` because a future would copy the body. The
  ## request body is buffered (`body`) or streamed from `producer` (navi bodyStream); `trailers` are sent after the body.
  ##
  ## Failure classification (issue #378): everything up to and including the submit
  ## raises a bare `QuicError` -- the request provably never reached the server and
  ## `producer` was never pulled, so the caller may fall back to h2/h1 for any method.
  ## Anything that fails once the stream is submitted raises `QuicSubmittedError`: the
  ## server may have processed the request and the producer may have been drained, so
  ## the caller must only fall back when the request is replayable and idempotent.
  ##
  ## A request that the server promised not to have processed raises `UnprocessedError`.
  ##
  ## `abort` (`Request.abort`) ends the wait and frees the stream, as does a server that
  ## does nothing for `readMs`.
  ##
  ## If `superseded` holds for the headers, they are all there is to the response, and it
  ## does not matter how it goes on.
  throwIfCancelled(abort)
  if not qc.alive: raise qc.lost(QuicError, "navi HTTP/3 connection is closed")
  let reqHdr = encodeH3Fields(headers)
  let reqTrl = encodeH3Fields(trailers)
  var b = body
  let streamed = producer != nil
  let pe = if streamed: H3PullEnv(producer: producer, givenUp: qc.givenUp)
           else: nil                                             # kept alive by this
  let pull = if streamed: h3PullThunk else: nil                  # async frame until done
  let bp = if not streamed and b.len > 0: cast[ptr char](addr b[0]) else: nil
  # The reader calls the pull env from a background task, long after this proc's last
  # textual use of `pe` (the submit below). That's before the await, so the async
  # transform would let `pe` be collected mid-request -> a use-after-free in the pull
  # callback. Pin it for the request's lifetime.
  if pe != nil: GC_ref(pe)
  let sid = navi_h3_submit(qc.c, verb.cstring, path.cstring, reqHdr.cstring, bp,
                           csize_t(if streamed: 0 else: b.len), pull, cast[pointer](pe),
                           reqTrl.cstring, 1, culonglong(maxBody),
                           culonglong(wireCap(maxBody)))
  if sid < 0:
    if pe != nil: GC_unref(pe)
    raise newException(QuicError, "navi HTTP/3 submit failed")
  let fut = newFuture[void]("navi.h3.stream")
  qc.started sid
  qc.waiters[sid] = fut
  qc.limitReads(sid, readMs)
  qc.startWait(sid)
  let hook =
    if abort.isNil: 0
    else: abort.armHook(proc() {.gcsafe, raises: [].} =
      {.cast(raises: []).}:
        if not fut.finished:
          fut.fail(newException(RequestCancelledError, "navi: request cancelled"))
        let looking = qc.recvReady.getOrDefault(sid, nil)
        if looking != nil and not looking.finished: looking.complete())
  var consumed = false                     # true once take_response has taken the stream
  defer:
    abort.disarmHook(hook)
    qc.waiters.del(sid)
    if pe != nil: GC_unref(pe)
    if not consumed and qc.c != nil:       # cancelled, reset, or take failed: free the
      navi_h3_stream_free(qc.c, sid)       # C stream so an abandoned request isn't left
    qc.wasRead(sid)
  wake(qc)
  # Submitted: from here a QUIC failure is indeterminate (the server may have
  # processed the request), so reclassify anything the reader fails this stream
  # with -- a connection teardown, a transport error -- as `QuicSubmittedError`.
  # The background reader fails every surviving waiter with a bare `QuicError`
  # ("connection closed"), and it cannot know which of them were submitted, so the
  # reclassification belongs here, where the submit is in scope. Chain the original
  # as the parent so its message, subtype and stack trace are not lost.
  try:
    if superseded != nil:
      var head: Http3Response
      while qc.c != nil and not responseHead(qc.c, sid, head) and not fut.finished:
        await qc.waitProgress(sid)      # (a short response may have ended by the first look)
      if head.status != 0 and superseded(head.status, head.headers):
        if not fut.finished and skim(qc.c, sid): discard await fut.withinMs(discardMs)
        throwIfCancelled(abort)
        new result
        result[] = move head
        return
    await fut
  except QuicSubmittedError:
    raise
  except QuicError as e:
    if qc.clientClosed: raise closedError()
    let failure = submittedError(qc.c, sid, e.msg)
    failure.parent = e
    raise failure

  if qc.c == nil:                          # `closeConn` came between
    raise qc.lost(QuicSubmittedError, "navi HTTP/3 connection closed")
  pe.raiseFailure()
  if navi_h3_stream_done(qc.c, sid) == 0: qc.checkExpired(sid)
  if navi_h3_stream_rejected(qc.c, sid) != 0: raise rejectedError()
  if navi_h3_stream_reset(qc.c, sid) != 0:
    # The stream was reset/aborted, not answered. The defer frees its C-side entry;
    # raise so the engine falls back to h2/h1 instead of a bogus empty response.
    raise submittedError(qc.c, sid, "navi HTTP/3 stream was reset")
  checkFields(qc.c, sid)
  if navi_h3_stream_too_large(qc.c, sid) != 0:
    # Body exceeded maxResponseBytes: the driver stopped buffering. A real (received)
    # response, so raise the same error the h1/h2 paths do rather than fall back.
    raise newException(ResponseTooLargeError, "navi: response exceeded maxResponseBytes")
  if navi_h3_stream_length_mismatch(qc.c, sid) != 0:
    # Cleanly ended but body != Content-Length: a real (received) response, so raise a
    # non-QuicError (IOError) that propagates rather than triggering the h2/h1 fallback.
    raise newException(IOError, h3BodyLengthErr)

  var status: clong
  var blen, hlen, tlen: csize_t
  var rbody = newString(64 * 1024)
  var hbuf = newString(16 * 1024)
  var tbuf = newString(16 * 1024)
  # take_response reports the true sizes; grow and retry if the fixed buffers were too
  # small (it only consumes the stream once everything fits), so a large buffered
  # response is never silently truncated (#275, #276).
  while true:
    if navi_h3_take_response(qc.c, sid, addr status, cast[ptr char](addr rbody[0]),
                             csize_t(rbody.len), addr blen,
                             cast[ptr char](addr hbuf[0]), csize_t(hbuf.len), addr hlen,
                             cast[ptr char](addr tbuf[0]), csize_t(tbuf.len),
                             addr tlen) != 0:
      raise newException(QuicSubmittedError, "navi HTTP/3 take_response failed")
    if int(blen) <= rbody.len and int(hlen) <= hbuf.len and int(tlen) <= tbuf.len:
      break
    if int(blen) > rbody.len: rbody = newStringUninit(int(blen))
    if int(hlen) > hbuf.len: hbuf = newString(int(hlen))
    if int(tlen) > tbuf.len: tbuf = newString(int(tlen))
  consumed = true                          # take_response erased the C stream on success
  rbody.setLen(int(blen))
  hbuf.setLen(int(hlen))
  tbuf.setLen(int(tlen))
  new result
  result[] = Http3Response(status: int(status), body: move rbody,
                           headers: parseH3Fields(hbuf), trailers: parseH3Fields(tbuf))

# --- streaming API (for stream()/SSE over h3) ------------------------------
# Unlike requestOnConn (which awaits the whole buffered response), these let the
# caller read a response incrementally: submit, await headers, then pull body
# chunks. A parked pull waits on a per-stream `recvReady` future (`waitProgress`,
# defined per backend) that the reader completes on each cycle that moved bytes, then
# re-checks the C-side buffers (mirrors the h2 mux's recvReady).

proc submitStream*(qc: QuicConn, verb, path: string,
                   headers: seq[(string, string)], body: string,
                   pull: H3BodyPull = nil, pullEnv: pointer = nil,
                   trailers: seq[(string, string)] = @[]): int64 =
  ## Open an h3 stream for a streaming read; returns the stream id (< 0 on error).
  ## `pull`/`pullEnv` optionally stream the request body (the caller keeps the env
  ## alive until the stream ends); `trailers` are sent after the body.
  if not qc.alive: return -1
  let reqHdr = encodeH3Fields(headers)
  let reqTrl = encodeH3Fields(trailers)
  var b = body
  let bp = if pull == nil and b.len > 0: cast[ptr char](addr b[0]) else: nil
  # Not buffered: unread body sits in C memory only up to the per-stream QUIC
  # flow-control window (8 MiB; the stream's offset is credited as navi reads).
  # `maxResponseBytes` is enforced navi-side per chunk by impl_stream's `CappedDecoder`,
  # which raises the same `ResponseTooLargeError`.
  result = navi_h3_submit(qc.c, verb.cstring, path.cstring, reqHdr.cstring, bp,
                          csize_t(if pull != nil: 0 else: b.len), pull, pullEnv,
                          reqTrl.cstring, 0, 0, 0)
  if result >= 0: qc.started result
  wake(qc)

proc awaitHeaders*(qc: QuicConn, sid: int64):
    Future[tuple[status: int, headers: seq[(string, string)]]] {.async.} =
  ## Await the response status + headers for `sid` (they arrive before any body).
  ##
  ## Only ever reached with `sid` already submitted (`submitStream` / `openConnect`),
  ## so EVERY failure here is post-submit and raises `QuicSubmittedError` (issue
  ## #378): the request is on the wire, the server may have processed it, and the
  ## caller may only fall back to h2/h1 when `mayFallBackFromH3` allows. That
  ## includes the connection-death check below -- the connection died AFTER the
  ## submit, which says nothing about whether the request was processed.
  var status: clong
  var hbuf = newString(16 * 1024)
  var ready: cint
  qc.startWait(sid)
  defer: qc.endWait(sid)
  while true:
    if qc.c == nil or qc.clientClosed:
      raise qc.lost(QuicSubmittedError, "navi HTTP/3 connection closed")
    var hlen: csize_t
    if navi_h3_response_headers(qc.c, sid, addr status, cast[ptr char](addr hbuf[0]),
                                csize_t(hbuf.len), addr hlen, addr ready) != 0:
      raise newException(QuicSubmittedError, "navi HTTP/3 stream gone")
    if ready != 0:
      if int(hlen) > hbuf.len:          # header block did not fit: grow and re-read
        hbuf = newString(int(hlen))      # (never truncate a header block, #276)
        continue
      hbuf.setLen(int(hlen))
      var hs: seq[(string, string)]
      let parts = hbuf.split('\n')
      var i = 0
      while i + 1 < parts.len:
        hs.add((parts[i], parts[i + 1])); i += 2
      return (int(status), hs)
    # A stream that finished without headers_done was reset/aborted before its response
    # headers. Without this check the pull parks forever (headers never become ready and
    # the reader only fails on whole-connection death) -- the streaming/tunnel hang of
    # #277. Mirror the sync awaitHeaders and raise; the caller frees the stream.
    if navi_h3_stream_done(qc.c, sid) != 0:
      checkFields(qc.c, sid)
      if navi_h3_stream_rejected(qc.c, sid) != 0: raise rejectedError()
      raise submittedError(qc.c, sid, "navi HTTP/3 stream ended before headers")
    if not qc.alive:                    # checked last: the headers may have come first
      if qc.clientClosed: raise closedError()
      raise submittedError(qc.c, sid, "navi HTTP/3 connection closed")
    qc.checkExpired(sid)
    await waitProgress(qc, sid)

proc readStreamBody*(qc: QuicConn, sid: int64): Future[string] {.async.} =
  ## The next body chunk of `sid`, or "" at end of body. Parks until data lands.
  ## Like `awaitHeaders`, every failure here is post-submit, so it raises
  ## `QuicSubmittedError` (#378).
  ##
  ## Reads into the connection's reusable scratch buffer and hands back a right-sized
  ## copy. Allocating a fresh `newString(64 * 1024)` per call and only `setLen`ing it
  ## down (setLen never shrinks the allocation) charged 64 KiB to every chunk, however
  ## small -- and an SSE flood is thousands of tiny chunks a second. Sharing one
  ## scratch across the connection's streams is safe on both backends: the read into
  ## it and the copy out of it are one synchronous FFI call apart, with no await
  ## between them.
  ##
  ## A connection that has ended is reported only after everything that arrived on it.
  const readCap = 64 * 1024
  if qc.scratch.len < readCap: qc.scratch = newString(readCap)
  var eof: cint
  qc.startWait(sid)
  defer: qc.endWait(sid)
  while true:
    if qc.c == nil or qc.clientClosed:
      raise qc.lost(QuicSubmittedError, "navi HTTP/3 connection closed")
    let n = navi_h3_read_body(qc.c, sid, cast[ptr char](addr qc.scratch[0]),
                              csize_t(readCap), addr eof)
    if n < 0: raise newException(QuicSubmittedError, "navi HTTP/3 stream gone")
    if n > 0:
      # read_body returned this stream's flow-control credit, so there are frames to
      # put on the wire: let the next park poke the reader (chronos; see waitProgress).
      qc.flushPending = true
      var chunk = newString(int(n))
      copyMem(addr chunk[0], addr qc.scratch[0], int(n))
      return chunk
    if eof != 0:
      checkFields(qc.c, sid)
      return ""
    if not qc.alive: raise qc.lost(QuicSubmittedError, "navi HTTP/3 connection closed")
    qc.checkExpired(sid)
    await waitProgress(qc, sid)

proc streamTrailers*(qc: QuicConn, sid: int64): seq[(string, string)] =
  ## Response trailer fields of `sid` (they land after the body EOF); "" if none.
  ## Read after `readStreamBody` returns "" and before `freeStream`.
  if qc.c == nil: return
  var tbuf = newString(16 * 1024)
  var tlen: csize_t
  while true:                          # grow and re-read if the block did not fit (#276)
    if navi_h3_response_trailers(qc.c, sid, cast[ptr char](addr tbuf[0]),
                                 csize_t(tbuf.len), addr tlen) != 0:
      return
    if int(tlen) <= tbuf.len: break
    tbuf = newString(int(tlen))
  tbuf.setLen(int(tlen))
  parseH3Fields(tbuf)

proc streamWasReset*(qc: QuicConn, sid: int64): bool =
  ## Whether `sid` ended by reset/abort rather than a clean end. Check at EOF.
  qc.c != nil and navi_h3_stream_reset(qc.c, sid) != 0

proc streamLengthMismatch*(qc: QuicConn, sid: int64): bool =
  ## Whether `sid` ended cleanly but its body length disagreed with Content-Length.
  qc.c != nil and navi_h3_stream_length_mismatch(qc.c, sid) != 0

proc streamTooLarge*(qc: QuicConn, sid: int64): bool =
  ## Whether `sid`'s body exceeded maxResponseBytes (the driver stopped buffering and
  ## flagged it; readStreamBody then reports EOF). Check at EOF, before freeStream.
  qc.c != nil and navi_h3_stream_too_large(qc.c, sid) == 1

proc uploadKey(sid: int64): int64 = -2 - sid
  ## `recvReady` key an upload parks on, apart from the reader of the same stream. Real
  ## ids are never negative and -1 is `settingsWaitId`.

proc freeStream*(qc: QuicConn, sid: int64) {.gcsafe, raises: [].} =
  ## Drop `sid` (after an EOF+reset check, or to abandon an undrained handle). A read or
  ## an upload still parked on it is woken, to find it gone.
  try:
    if qc.c != nil: navi_h3_stream_free(qc.c, sid)
    for key in [sid, uploadKey(sid)]:
      let parked = qc.recvReady.getOrDefault(key, nil)
      if parked != nil:
        qc.recvReady.del(key)
        if not parked.finished: parked.complete()
  except Exception: discard   # asyncdispatch types `complete` as raising; it cannot here
  qc.wasRead(sid)

# --- duplex request bodies (stream() with a body) ----------------------------
# The body is queued chunk by chunk while the response is read. The driver's reader
# pauses when the queue is empty, so a producer that awaits is not a problem here, as it
# is for the synchronous pull of `requestOnConn`.

proc submitUpload*(qc: QuicConn, verb, path: string,
                   headers: seq[(string, string)]): int64 =
  ## Like `submitStream`, with the send side left open for `uploadSend`/`uploadFinish`.
  if not qc.alive: return -1
  let reqHdr = encodeH3Fields(headers)
  result = navi_h3_upload_open(qc.c, verb.cstring, path.cstring, reqHdr.cstring)
  if result >= 0: qc.started result
  wake(qc)

proc uploadPending*(qc: QuicConn, sid: int64): int64 =
  ## Body bytes queued or unacknowledged; -1 once `sid` takes no more (see `uploading`).
  if qc.c == nil: -1'i64 else: navi_h3_upload_pending(qc.c, sid)

proc uploading*(qc: QuicConn, sid: int64): bool =
  ## Whether the request body of `sid` is still wanted: false once the stream is gone or
  ## its response has ended.
  qc.alive and qc.uploadPending(sid) >= 0

proc uploadSent*(qc: QuicConn, sid: int64): bool =
  ## Whether the whole request, its end included, has been written to the wire.
  qc.c != nil and navi_h3_upload_sent(qc.c, sid) != 0

proc uploadSend*(qc: QuicConn, sid: int64, data: string) =
  if data.len > 0 and
     navi_h3_tunnel_send(qc.c, sid, unsafeAddr data[0], csize_t(data.len)) != 0:
    raise newException(QuicSubmittedError, "navi HTTP/3 upload failed")
  wake(qc)

proc uploadFinish*(qc: QuicConn, sid: int64, trailers: seq[(string, string)]) =
  ## End the request body, followed by `trailers`.
  let blob = encodeH3Fields(trailers)
  if navi_h3_upload_finish(qc.c, sid, blob.cstring) != 0:
    raise newException(QuicSubmittedError, "navi HTTP/3 upload failed")
  wake(qc)

proc awaitUploadProgress*(qc: QuicConn, sid: int64): Future[void] =
  ## Park an upload until the connection has moved (acknowledgements, window updates).
  qc.waitProgress(uploadKey(sid))

# --- WebSocket-over-h3 tunnel (RFC 9220 Extended CONNECT) ---------------------
# A CONNECT stream kept open for full-duplex frames: openConnect handshakes,
# tunnelSend/tunnelRecv move frame bytes, tunnelClose half-closes. The background
# reader drives the socket, so these just queue work and wake it.

const settingsWaitId = -1'i64
  ## Synthetic `recvReady` key for the peer-SETTINGS park below. Real stream ids are
  ## never negative, so it cannot collide with one (and a WebSocket owns a dedicated
  ## connection, so there is only ever one waiter).

proc awaitPeerSettings(qc: QuicConn, readMs: int) {.async.} =
  ## Park until the peer's SETTINGS frame has been received (RFC 9114 7.2.4). The
  ## reader completes every parked progress future on each cycle that moved bytes, and
  ## SETTINGS can only arrive on such a cycle, so this re-checks the C-side flag
  ## exactly like a parked header/body pull. Returns early if the connection dies; the
  ## caller re-checks `alive`. Waits for `readMs` at most, unless that is 0.
  if readMs > 0: qc.limits[settingsWaitId] = H3ReadLimit(ms: readMs)
  qc.startWait(settingsWaitId)
  defer: qc.limits.del(settingsWaitId)
  while qc.alive and navi_h3_peer_settings_seen(qc.c) == 0:
    qc.checkExpired(settingsWaitId)
    await waitProgress(qc, settingsWaitId)

proc openConnect*(qc: QuicConn, path: string, headers: seq[(string, string)],
                  protocol: string, readMs = 0): Future[tuple[sid: int64, status: int,
                                headers: seq[(string, string)]]] {.async.} =
  ## Open an Extended CONNECT tunnel with `:protocol` and await its response head. The
  ## stream is left open for tunnelSend/tunnelRecv.
  ##
  ## Waits for the peer's SETTINGS and requires SETTINGS_ENABLE_CONNECT_PROTOCOL
  ## first (RFC 9220 / RFC 8441 3): a server that does not support Extended CONNECT
  ## then fails fast with a clear `ProtocolError` instead of late via a stream reset
  ## (#393). The h2 mux gates the same way (h2mux_common.openConnect), with the same
  ## error type and wording. Each wait for the server is bounded by `readMs`, and the
  ## whole open by the caller's timeout guard, as on h2.
  if not qc.alive: raise newException(QuicError, "navi HTTP/3 connection closed")
  await qc.awaitPeerSettings(readMs)
  if not qc.alive:
    raise newException(QuicError,
      "navi HTTP/3 connection closed before the server's SETTINGS")
  if navi_h3_peer_allows_connect(qc.c) == 0:
    raise newException(response.ProtocolError, h3NoConnectProtocolErr)
  let reqHdr = encodeH3Fields(headers)
  let sid = navi_h3_open_connect(qc.c, path.cstring, reqHdr.cstring, protocol.cstring)
  if sid < 0: raise newException(QuicError, "navi: HTTP/3 Extended CONNECT failed to open")
  qc.started sid
  qc.limitReads(sid, readMs)
  wake(qc)
  try:
    let (status, fields) = await qc.awaitHeaders(sid)
    qc.limits.del(sid)   # `receive` has its own
    return (sid, status, fields)
  except CatchableError:
    qc.freeStream(sid)   # reset before headers (#277): free the C stream, don't leak it
    raise

proc tunnelWritten*(qc: QuicConn, sid: int64): int64 =
  ## The bytes of the tunnel that the peer has had room for so far.
  var queued, written: uint64
  if qc.c != nil: discard navi_h3_tunnel_progress(qc.c, sid, addr queued, addr written)
  written.int64

proc tunnelBusy*(qc: QuicConn, sid: int64, last: var int): bool =
  ## Whether the peer has made room for some of the tunnel since the look that left `last`,
  ## with more still waiting for it.
  var queued, written: uint64
  if qc.c != nil: discard navi_h3_tunnel_progress(qc.c, sid, addr queued, addr written)
  result = written.int > last and written < queued
  last = written.int

proc tunnelSend*(qc: QuicConn, sid: int64, data: string,
                 control = false): Future[void] {.async.} =
  ## Send `data` as tunnel DATA on `sid` (never END_STREAM) and wait until it is written,
  ## which takes room in the peer's window. Tunnel bytes go out in the order of the calls.
  ## A `control` frame does not wait, within the limit of `ControlBacklog`.
  ## Raises `IOError` if the tunnel ends before all of `data` is out.
  if not qc.alive: raise qc.lost(IOError, tunnelClosedErr)
  if data.len == 0: return
  if navi_h3_tunnel_send(qc.c, sid, unsafeAddr data[0], csize_t(data.len)) != 0:
    raise newException(IOError, "navi: HTTP/3 tunnel send failed")     # (it copies)
  var goal, queued, written: uint64
  discard navi_h3_tunnel_progress(qc.c, sid, addr goal, addr written)
  wake(qc)
  if control and qc.control.admits(data.len, goal.int64, written.int64): return
  # Several sends may wait, beside a receive: each parks under a key of its own.
  dec qc.sendKey
  let key = sendKeys + qc.sendKey
  while true:
    if qc.c == nil: raise qc.lost(IOError, tunnelClosedErr)
    let over = navi_h3_tunnel_progress(qc.c, sid, addr queued, addr written) != 0
    if written >= goal: return
    if over or not qc.alive: raise qc.lost(IOError, tunnelClosedErr)
    await qc.waitProgress(key)

proc tunnelRecv*(qc: QuicConn, sid: int64): Future[string] =
  ## The next inbound tunnel chunk, or "" once the peer half-closes.
  qc.readStreamBody(sid)

proc tunnelClose*(qc: QuicConn, sid: int64) {.async.} =
  ## Half-close the send side, then drop the stream. The caller closes the connection
  ## right after this and the reader ends without another cycle, so the end goes out here.
  if qc.alive and qc.c != nil:
    discard navi_h3_tunnel_close(qc.c, sid)
    discard navi_h3_flush(qc.c)
  qc.freeStream(sid)

proc closeConn*(qc: QuicConn, clientClosed = false): Future[void] {.async.} =
  ## Stop the reader and free the connection, along with what has not been read. One that
  ## ended by itself is left to its last reader (see `ended`). Idempotent. With
  ## `clientClosed` the requests on it end with `ClientClosedError`.
  if qc.c != nil and qc.alive:
    qc.clientClosed = clientClosed
    qc.alive = false
    wake(qc)                      # let the reader observe `not alive` and exit
    await qc.readerDone
    qc.freeDriver()
