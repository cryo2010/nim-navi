## How a connection ends, `include`d by `quic_async.nim` and `quic_chronos.nim` ahead of
## their readers (`quic_common.nim`, the rest of the shared part, comes after them). Not a
## standalone module.

proc freeDriver(qc: QuicConn) =
  let c = qc.c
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

proc wasRead(qc: QuicConn, sid: int64) =
  ## `sid` is read or abandoned. The last one on a dead connection frees the driver.
  qc.unread.excl sid
  if qc.leftover.c != nil and qc.unread.len == 0: qc.freeDriver()

const sendKeys = low(int64) div 2
  ## `recvReady` keys from here down belong to `tunnelSend`.

proc wakeSenders(qc: QuicConn) =
  ## Datagrams have gone out: a `tunnelSend` may be done. The end of the reader's cycle
  ## would be late for that, since the peer has to answer first.
  for key, fut in qc.recvReady:
    if key <= sendKeys and not fut.finished: fut.complete()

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
