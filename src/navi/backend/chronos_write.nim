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
  import std/[nativesockets, oserrors]
  from std/posix import EAGAIN, EWOULDBLOCK, EINTR, ECONNRESET, MSG_NOSIGNAL
import ../core/response  # for navi's TimeoutError
import ./timing, ./chronos_timers, ./chronos_idle, ./unsent

type
  WriteEnd* = enum
    weNone       ## no write has failed (or it is Windows, where reads tell all)
    weClosed     ## one has, and the peer had ended the stream before
    weReset      ## one has, on a reset that came instead of that end

  WriteQueue* = object of SendWaits
    ## The writes of one transport, in the order they were started.
    last: Future[void]      ## the pump of the latest one
    ended*: WriteEnd
    stalled*: bool          ## the transport was closed, as the peer took nothing

when not defined(windows):
  proc room(transport: StreamTransport): Future[void] =
    ## Until the kernel may have room again, or the transport is closed. Not a write of
    ## chronos: that takes a connection's error off the socket and keeps it to itself.
    let fut = newFuture[void]("navi.room")
    let fd = transport.fd
    if addWriter2(fd, proc(_: pointer) {.gcsafe, raises: [].} =
      if not transport.closed(): discard removeWriter2(fd)
      if not fut.finished: fut.complete()).isErr:
      raise newException(IOError, "navi: connection closed")
    fut

  proc failure(transport: StreamTransport, err: int32): WriteEnd =
    ## What a write that failed with `err` says about the end of the stream. Linux reports
    ## EPIPE if the peer's FIN came before the reset. Elsewhere it is always that, and the
    ## reset is still on the socket.
    let reset =
      try: err == ECONNRESET or
           SocketHandle(transport.fd).getSockOptInt(SOL_SOCKET.int, SO_ERROR.int) == ECONNRESET
      except OSError: false
    if reset: weReset else: weClosed

  proc sendNow(transport: StreamTransport, data: ref string, off: int,
               queue: ref WriteQueue): int =
    ## Give the kernel what it has room for, from `off` on; 0 when it has none.
    # The read that found the end may have taken the error, and this write the rest of it.
    if queue.ended == weNone and transport.endedByReset(): queue.ended = weReset
    while true:
      # Checked each time: once closed, the descriptor may be somebody else's.
      if transport.closed(): raise newException(IOError, "navi: connection closed")
      let n = posix.send(SocketHandle(transport.fd), addr data[][off],
                         sendLen(data[].len - off), MSG_NOSIGNAL)
      if n > 0: return n
      let err = osLastError().int32
      if err == EAGAIN or err == EWOULDBLOCK: return 0
      if err != EINTR:
        if queue.ended == weNone: queue.ended = transport.failure(err)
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
      # A peer that has gone makes chronos report fewer bytes, not an error. A close on
      # our side is an error, but one of chronos and not the IOError it is elsewhere.
      let sent = try: await transport.write(addr data[][off], piece)
                 except TransportError as e:
                   raise newException(IOError, "navi: socket write failed: " & e.msg)
      if sent != piece:
        raise newException(IOError, "navi: connection closed by the peer")
    else:
      # Straight to the socket, so that every byte the kernel takes is counted. chronos
      # would keep to itself how much of a piece is gone: with a slow peer that is all
      # the progress there is.
      let piece = transport.sendNow(data, off, queue)
      if piece == 0: await transport.room()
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
        while not await sending.withinMs(limit.waitMs):
          if limit.stalled(queue, fd):
            queue.stalled = true       # a read may learn of the end before our caller
            transport.close()
            raise newException(response.TimeoutError, writeTimeoutMsg(stallMs))
    finally: endWait(queue, wait)
  await sending
