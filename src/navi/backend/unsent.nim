## How much of what was written to a socket the peer has not taken yet.
##
## A send that cannot continue waits for the socket to become writable, but a kernel
## only reports that once a good part of the send buffer is free (a third of it on
## Linux, which can be megabytes). A peer that reads slowly but steadily can take
## longer than `timeouts.read` to get there, so before a wait is called a stall the
## backends compare this count: if it went down, the peer is alive.

import std/nativesockets
when defined(linux) or defined(macosx): import std/posix

when defined(linux):
  var TIOCOUTQ {.importc, header: "<sys/ioctl.h>".}: culong
  proc cIoctl(fd: cint, request: culong, arg: ptr cint): cint
    {.importc: "ioctl", header: "<sys/ioctl.h>".}
elif defined(macosx):
  var SO_NWRITE {.importc, header: "<sys/socket.h>".}: cint

proc unsentBytes*(fd: SocketHandle): int {.raises: [].} =
  ## Bytes queued in the kernel for `fd` that the peer has not acknowledged, or -1
  ## where the platform cannot tell (Windows, the BSDs).
  result = -1
  when defined(linux):
    var n: cint
    if cIoctl(cint(fd), TIOCOUTQ, addr n) == 0: result = n.int
  elif defined(macosx):
    var n: cint
    var size = SockLen(sizeof n)
    if getsockopt(fd, SOL_SOCKET, SO_NWRITE, addr n, addr size) == 0: result = n.int

const stallChunk* = 64 * 1024
  ## What the async backends hand over at a time while a stall is watched for: a
  ## finished piece is progress wherever `unsentBytes` cannot tell.

type SendWaits* = object
  ## The waits of one connection's writes, for its reader (async backends). A peer that
  ## is still taking an upload owes no answer yet, so the read limit leaves it to the
  ## write's own. Writes that never had to wait say nothing about the peer.
  waiting*: int        ## under way
  queued*: int         ## chronos only: writes it has yet to finish, waited for or not
  over*: int           ## finished so far

proc sending*(w: ref SendWaits, seen: var int): bool {.raises: [].} =
  ## Whether a write is waiting, or has done so since the `over` in `seen`, which is
  ## brought up to date.
  if w.isNil: return false
  result = w.waiting > 0 or w.over != seen
  seen = w.over

type StallWatch* = object
  ## Tells a stalled send from a slow one, over the waits between two bytes written.
  left: int

proc startWatch*(fd: SocketHandle): StallWatch {.raises: [].} =
  StallWatch(left: unsentBytes(fd))

proc progressed*(w: var StallWatch, fd: SocketHandle): bool {.raises: [].} =
  ## Whether the peer has taken anything since the last look.
  let now = unsentBytes(fd)
  result = now >= 0 and now < w.left
  w.left = now
