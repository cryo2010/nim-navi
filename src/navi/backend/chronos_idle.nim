## What a chronos stream transport has to read, without reading it.
##
## chronos reads ahead into a buffer of its own: always on Windows, where an overlapped
## read is posted as soon as the last one completed, and on POSIX while the transport is
## registered with the selector. Neither that buffer nor the state of the read has a
## public accessor, hence the `privateAccess`.

import std/[importutils, nativesockets]
import pkg/chronos, pkg/chronos/transports/stream, pkg/chronos/bipbuffer
import ./readiness

type
  Waiting* = enum
    inNothing    ## open, and a read would wait
    inBuffer     ## bytes in the transport's buffer: a `readOnce` completes at once
    inSocket     ## something on the socket, and no read of chronos' own is registered
                 ## for it: the socket may be read directly
    inFlight     ## something that only a turn of the event loop can deliver
    inEnd        ## the end of the stream, an error, or closed

proc waiting*(t: StreamTransport): Waiting {.raises: [].} =
  privateAccess(StreamTransport)
  if t.isNil or t.closed or t.failed: return inEnd
  if t.buffer.len > 0: return inBuffer
  if t.finished: return inEnd
  when defined(windows):
    if ReadPending in t.state:
      const statusPending = 0x103         # what the kernel leaves until it completes
      return if cast[int](t.rovl.internal) == statusPending: inNothing else: inFlight
  if not readableNow(SocketHandle(t.fd)): inNothing
  elif ReadPaused in t.state: inSocket
  else: inFlight
