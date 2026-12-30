## What a chronos stream transport has to read, without reading it.
##
## chronos reads ahead into a buffer of its own: always on Windows, where an overlapped
## read is posted as soon as the last one completed, and on POSIX while the transport is
## registered with the selector. Neither that buffer nor the state of the read has a
## public accessor, hence the `privateAccess`.

import std/[importutils, nativesockets]
when defined(windows): from std/winlean import recv
else: from std/posix import getsockname, getpeername, AF_UNIX, SockAddr, Sockaddr_storage, SockLen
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

proc endedByReset*(t: StreamTransport): bool {.raises: [].} =
  ## For a transport that has been read to its end: whether that was an error rather than
  ## the peer's FIN; false for one that has not. chronos reports a reset as an ordinary
  ## end, so the socket is asked. Not for after a failed write (`WriteQueue.ended`).
  privateAccess(StreamTransport)
  if t.isNil or t.closed: return false
  if ReadError in t.state: return true
  if ReadEof notin t.state: return false
  let fd = SocketHandle(t.fd)
  when defined(windows):
    var b: char
    recv(fd, addr b, 1, 0) < 0          # it fails again and again; after a FIN it is 0
  else:
    # The failed read took the error with it, but a reset also takes the peer's address
    # away, which a FIN does not. The end of a Unix socket may do so as well. A reset that
    # answered a write of ours can have come after the FIN: that one is still on the socket.
    var address: Sockaddr_storage
    var len = sizeof(address).SockLen
    if getsockname(posix.SocketHandle(fd), cast[ptr SockAddr](addr address), addr len) == 0 and
       address.ss_family.cint == AF_UNIX: return false
    len = sizeof(address).SockLen
    if getpeername(posix.SocketHandle(fd), cast[ptr SockAddr](addr address), addr len) == 0:
      return false
    try: fd.getSockOptInt(SOL_SOCKET.int, SO_ERROR.int) == 0
    except OSError: false
