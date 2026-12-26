## Writes on a chronos transport that give up on a peer which has stopped reading, and
## that survive their caller being cancelled.
##
## chronos keeps a write it could not finish in the transport's queue, pointing into the
## caller's string, or into a copy that it frees as soon as the write's future is
## finished. Cancelling that future finishes it but leaves the entry queued, so chronos
## would go on to send whatever the freed memory holds by then, in the clear if this is
## the ciphertext of a TLS session. So the futures here are never cancelled, and the
## string lives until chronos is done with it.

import pkg/chronos, pkg/chronos/transports/stream
from std/nativesockets import SocketHandle
import ../core/response  # for navi's TimeoutError
import ./timing, ./unsent

proc queue(transport: StreamTransport, data: ref string, off, n: int,
           waits: ref SendWaits): Future[int] =
  ## Hand `n` bytes of `data` to chronos.
  let piece = transport.write(addr data[][off], n)
  if not piece.finished:
    inc waits.queued
    piece.addCallback(proc(_: pointer) {.gcsafe, raises: [].} =
      discard data.isNil            # captured: this is what keeps it alive
      dec waits.queued)
  piece

proc boundedWrite*(transport: StreamTransport, data: ref string, stallMs: int,
                   waits: ref SendWaits) {.async.} =
  ## Write all of `data`, which must not change afterwards. When `stallMs` is set and the peer takes nothing for that
  ## long, close the transport, since part of a record or frame may be out, and raise
  ## navi's TimeoutError. If the caller is cancelled, what is left still goes out in the
  ## background: an h2 connection has other streams on it, which a torn frame would
  ## end. The caller keeps other writers out, as `data` may go in pieces.
  var off = 0
  while off < data[].len:
    let n = if stallMs > 0: min(stallChunk, data[].len - off) else: data[].len - off
    let piece = transport.queue(data, off, n, waits)
    off += n
    if not piece.finished:
      let fd = SocketHandle(transport.fd)
      var watch = startWatch(fd)
      var ahead = waits.queued
      inc waits.waiting
      try:
        # `join`, because a cancellation would otherwise reach the write (see above).
        if stallMs <= 0: await piece.join()
        else:
          while not await withTimeout(piece.join(), stallMs.milliseconds):
            # The piece may be behind what a cancelled caller left (below): one of
            # those going out counts as well.
            if not watch.progressed(fd) and waits.queued == ahead:
              transport.close()
              raise newException(response.TimeoutError, writeTimeoutMsg(stallMs))
            ahead = waits.queued
      except CancelledError as e:
        while off < data[].len:
          let n = min(stallChunk, data[].len - off)
          discard transport.queue(data, off, n, waits)
          off += n
        raise e
      finally:
        dec waits.waiting
        inc waits.over
    discard await piece
