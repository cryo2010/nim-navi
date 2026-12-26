## Writes on a chronos transport that give up on a peer which has stopped reading, and
## that survive their caller being cancelled.
##
## Who owns what: `boundedWrite` hands the bytes to a `pump`, which is never cancelled
## and keeps them alive until they are out or the transport is closed. The caller only
## waits for it. That is what makes a cancelled write safe: chronos itself finishes the
## future of a write that is cancelled but goes on sending it, from memory that the
## caller has freed by then, in the clear if it is the ciphertext of a TLS session.
##
## What ends a wait: the pump being done, the transport being closed, the caller being
## cancelled, or the peer taking nothing for `stallMs`, which closes the transport.

import pkg/chronos, pkg/chronos/transports/stream
from std/nativesockets import SocketHandle
when not defined(windows):
  import std/oserrors
  from std/posix import EAGAIN, EWOULDBLOCK, EINTR, MSG_NOSIGNAL
import ../core/response  # for navi's TimeoutError
import ./timing, ./unsent

type WriteQueue* = object of SendWaits
  ## The writes of one transport, in the order they were started.
  last: Future[void]      ## the pump of the latest one

when not defined(windows):
  proc sendNow(transport: StreamTransport, data: ref string, off: int): int =
    ## Give the kernel what it has room for, from `off` on; 0 when it has none.
    while true:
      # Checked each time: once closed, the descriptor may be somebody else's.
      if transport.closed(): raise newException(IOError, "navi: connection closed")
      let n = posix.send(SocketHandle(transport.fd), addr data[][off],
                         sendLen(data[].len - off), MSG_NOSIGNAL)
      if n > 0: return n
      let err = osLastError().int32
      if err == EAGAIN or err == EWOULDBLOCK: return 0
      if err != EINTR:
        raise newException(IOError, "navi: socket write failed: " &
                           osErrorMsg(OSErrorCode(err)))

proc pump(transport: StreamTransport, data: ref string, queue: ref WriteQueue,
          before: Future[void]) {.async.} =
  ## Send all of `data`, after the write `before`.
  if not before.isNil and not before.finished: await before.join()
  var off = 0
  while off < data[].len:
    when defined(windows):
      let piece = min(stallChunk, data[].len - off)
    else:
      # Straight to the socket, so that every byte the kernel takes is counted. chronos
      # would keep to itself how much of a piece is gone: with a slow peer that is all
      # the progress there is. It only gets one byte, to wait for room with.
      let n = transport.sendNow(data, off)
      off += n
      queue.accepted += n
      if off == data[].len: break
      const piece = 1
    # A peer that has gone makes chronos report fewer bytes, not an error.
    if await(transport.write(addr data[][off], piece)) != piece:
      raise newException(IOError, "navi: connection closed by the peer")
    off += piece
    queue.accepted += piece

proc boundedWrite*(transport: StreamTransport, data: ref string, stallMs: int,
                   queue: ref WriteQueue) {.async.} =
  ## Write all of `data`, which must not change afterwards, behind the writes started
  ## before it. When `stallMs` is set and the peer takes nothing for that long, close
  ## the transport, since part of a record or frame may be out, and raise navi's
  ## TimeoutError. If the caller is cancelled, the rest still goes out in the
  ## background: an h2 connection has other streams on it, which a torn frame would end.
  let sending = transport.pump(data, queue, queue.last)
  if not sending.finished:
    queue.last = sending
    inc queue.queued
    sending.addCallback(proc(_: pointer) {.gcsafe, raises: [].} =
      dec queue.queued
      if queue.last == sending: queue.last = nil)
    let fd = SocketHandle(transport.fd)
    var limit = startSend(queue, fd, stallMs)
    let wait = beginWait(queue, data[].len)
    try:
      # `join`, because a cancellation would otherwise reach the pump.
      if stallMs <= 0: await sending.join()
      else:
        while not await withTimeout(sending.join(), limit.waitMs.milliseconds):
          if limit.stalled(queue, fd):
            transport.close()
            raise newException(response.TimeoutError, writeTimeoutMsg(stallMs))
    finally: endWait(queue, wait)
  await sending
