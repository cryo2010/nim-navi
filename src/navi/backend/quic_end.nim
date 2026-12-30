## How a connection ends, `include`d by `quic_async.nim` and `quic_chronos.nim` ahead of
## their readers (`quic_common.nim`, the rest of the shared part, comes after them). Not a
## standalone module.

proc wake(qc: QuicConn)

proc freeDriver(qc: QuicConn) =
  let c = qc.c
  qc.standing.look(c)
  qc.c = nil
  qc.leftover.c = nil
  if c != nil: navi_h3_close(c)

proc ended(qc: QuicConn) =
  ## The reader is done. The driver stays while a stream has not been read to its end, as
  ## it holds what arrived: a server that sends its last words and closes must be heard,
  ## however late the caller reads.
  if qc.unread.len == 0: qc.freeDriver()
  else: qc.leftover.c = qc.c
  if not qc.readerDone.finished: qc.readerDone.complete()

proc started(qc: QuicConn, sid: int64) =
  ## `sid` is open, and somebody waits for what comes on it.
  qc.unread.incl sid
  qc.idleSince = getMonoTime()

proc wasRead(qc: QuicConn, sid: int64) =
  ## `sid` is read or abandoned. The last one on a dead connection frees the driver, and
  ## the last one on a connection that is being retired ends it.
  qc.unread.excl sid
  # (Later if somebody has been handed the connection since `sid` started.)
  if qc.unread.len == 0: qc.idleSince = max(qc.idleSince, getMonoTime())
  qc.limits.del sid
  if qc.alive and navi_h3_reset_waiting(qc.c) != 0:   # the server is to know at once
    {.cast(gcsafe).}:
      {.cast(raises: []).}: wake(qc)
  if qc.retiring and qc.alive and qc.unread.len == 0:
    qc.alive = false
    {.cast(gcsafe).}:
      {.cast(raises: []).}: wake(qc)
  if qc.leftover.c != nil and qc.unread.len == 0: qc.freeDriver()

const sendKeys = low(int64) div 2
  ## `recvReady` keys from here down belong to `tunnelSend`.

proc wakeSenders(qc: QuicConn) =
  ## Datagrams have gone out: a `tunnelSend` may be done. The end of the reader's cycle
  ## would be late for that, since the peer has to answer first.
  for key, fut in qc.recvReady:
    if key <= sendKeys and not fut.finished: fut.complete()

proc checkReads(qc: QuicConn) =
  ## End the waits for a response in which the server has done nothing for that stream for
  ## `timeouts.read`, neither sent something nor taken some of the request body. Runs
  ## after each cycle of the reader, of which there are at least ten a second.
  if qc.limits.len == 0 or not qc.alive: return
  let now = getMonoTime()
  for sid, l in qc.limits.mpairs:
    if not l.waiting or l.expired: continue
    let moved = navi_h3_stream_moved(qc.c, sid)
    # A producer is not waited for either once the server has refused the rest of the body.
    if l.held and navi_h3_upload_pending(qc.c, sid) >= 0 or moved != l.moved:
      l.moved = moved
      l.since = now
    elif (now - l.since).inMilliseconds >= l.ms:
      l.expired = true
      # An acknowledgement takes one round trip. Without anything in flight there is none.
      if navi_h3_in_flight(qc.c) != 0 and navi_h3_silent_ms(qc.c) >= uint64(l.ms div 2):
        qc.silent = true
      for fut in [qc.waiters.getOrDefault(sid, nil), qc.recvReady.getOrDefault(sid, nil)]:
        if fut != nil and not fut.finished: fut.complete()

proc finishWaiters(qc: QuicConn) =
  ## End every wait on a connection that is over.
  for sid, fut in qc.waiters:
    if fut.finished: continue
    if navi_h3_stream_done(qc.c, sid) != 0: fut.complete()  # answered before it ended
    else: fut.fail(newException(QuicError, "navi HTTP/3 connection closed"))
  qc.waiters.clear()
  for sid, fut in qc.recvReady:       # these look for themselves
    if not fut.finished: fut.complete()
  qc.recvReady.clear()
