## How much of what was written to a socket the peer has not taken yet.
##
## A send that cannot continue waits for the socket to become writable, but a kernel
## only reports that once a good part of the send buffer is free (a third of it on
## Linux, which can be megabytes). A peer that reads slowly but steadily can take
## longer than `timeouts.read` to get there, so before a wait is called a stall the
## backends compare this count: if it went down, the peer is alive. The same count tells
## a reader that the peer is still busy with an upload and owes no answer yet.

import std/[monotimes, nativesockets, times]
when defined(linux) or defined(macosx): import std/posix
from ./timing import deadlineAfter

when defined(linux):
  var TIOCOUTQ {.importc, header: "<sys/ioctl.h>".}: culong
  proc cIoctl(fd: cint, request: culong, arg: ptr cint): cint
    {.importc: "ioctl", header: "<sys/ioctl.h>".}
elif defined(macosx):
  var SO_NWRITE {.importc, header: "<sys/socket.h>".}: cint

proc noSigPipe*(fd: SocketHandle) {.raises: [].} =
  ## Have a write to `fd` whose peer has gone fail with EPIPE, and not with the signal
  ## SIGPIPE as well, which ends a program that does not ignore it. Nim's runtime does, but
  ## not with `-d:noSignalHandler`, and a program may undo it. macOS has this for a socket;
  ## elsewhere each send says it, with MSG_NOSIGNAL.
  when defined(macosx):
    var on = 1.cint
    discard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, addr on, SockLen(sizeof on))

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

const
  stallChunk* = when defined(windows): 16 * 1024 else: 64 * 1024
    ## What an async backend hands over at a time where it cannot write to the socket
    ## itself (Windows). A finished piece is the only progress there is to see there,
    ## so a peer has to take one within the limit: not too large, then.
  maxSend* {.intdefine: "naviMaxSend".} = when defined(windows): 64 * 1024 else: 1 shl 30
    ## The most to hand to one write call: SSL_write and Winsock take a C int. Windows
    ## accepts one write of any size, whole, as long as its send buffer has any room at
    ## all. That write can then neither be seen to stall nor be taken back when the
    ## request is given up, so there it only gets small ones.
  chatter = 16 * 1024
    ## What a peer may be about to acknowledge at any moment (pings, small requests).
    ## Only more than this says that it is still busy with an upload.
  quickWaitMs {.intdefine: "naviQuickWaitMs".} = when defined(windows): 50 else: 0
    ## Overlapped writes wait for their completion packet even if there was room. One
    ## that is over sooner than this says nothing about the peer. 0: a write only waits
    ## when there is no room. (The define is for the tests.)

proc sendLen*(left: int): int {.inline.} =
  ## How much of `left` bytes to give to one write call.
  min(left, maxSend)

type
  SendWaits* {.inheritable.} = object
    ## What the writes of one connection tell its reader (async backends).
    waiting*: int        ## callers waiting for a write that found no room
    over*: int           ## such waits so far that have ended
    accepted*: int       ## bytes the kernel has taken so far
    behind: bool         ## the last `busyPeer` found a backlog
    small: int           ## bytes in slow small writes that have not counted yet
    queued*: int         ## chronos only: writes not finished yet, waited for or not

  Progress* = object
    ## The state of a connection's sends at the last look, to tell a peer that has
    ## stopped from one that is slow. The peer took `accepted` minus what is still
    ## `left`, so that is what has to have grown: `left` alone also stays level when
    ## the kernel takes new data as fast as the peer does.
    left, accepted: int

proc look*(waits: ref SendWaits, fd: SocketHandle): Progress {.raises: [].} =
  Progress(left: unsentBytes(fd), accepted: if waits.isNil: 0 else: waits.accepted)

proc taken*(p: Progress): int {.inline.} = p.accepted - max(p.left, 0)

proc progressed*(p: var Progress, waits: ref SendWaits, fd: SocketHandle): bool
    {.raises: [].} =
  ## Whether the peer has taken anything since the last look.
  let now = look(waits, fd)
  result = now.taken > p.taken
  p = now

proc uploading*(p: var Progress, waits: ref SendWaits, fd: SocketHandle): bool
    {.raises: [].} =
  ## Whether the peer has been working through a backlog since the last look, so that it
  ## owes no answer yet. A small write that it takes at once is none: a WebSocket peer
  ## that hangs still acknowledges pings.
  let before = p
  if not p.progressed(waits, fd) or p.left < 0: return false
  p.taken - before.taken < before.left or before.left > chatter or p.left > chatter

proc busyPeer*(last: var int, waits: ref SendWaits, fd: SocketHandle,
               writing: bool): bool {.raises: [].} =
  ## Whether the peer has taken anything since the look that left `last`, with more still
  ## on its way to it, or the rest of a backlog that it may only just be getting round to.
  ## For the keepalives: a ping is behind that, so it cannot have been answered yet. The
  ## system of a peer that hangs goes on to acknowledge what fits into its buffer, the ping
  ## itself or messages, so without a backlog that says nothing.
  let now = look(waits, fd)
  let rest = if waits.isNil: last > low(int) and now.taken - last > chatter
             else: waits.behind
  result = now.taken > last and (writing or now.left > 0 or rest)
  last = now.taken
  if not waits.isNil: waits.behind = now.left > chatter

type QuietStep* = enum
  qsWait, qsPing, qsDead

proc quietInterval*(pinged: var bool, busy: bool): QuietStep =
  ## What a keepalive has to do after an interval in which nothing came from the peer:
  ## ping it, and give it up after a second such interval in a row (`pinged`). One that is
  ## `busy` (see `busyPeer`) gets both again.
  if busy:
    pinged = false
    qsWait
  elif pinged: qsDead
  else:
    pinged = true
    qsPing

proc backlog*(p: Progress): bool {.inline.} = p.left > chatter

type ReadLimit* = object
  ## When a read has waited for too long. `timeouts.read` runs from the start of the
  ## read, from the last moment a write was waiting for room (that one has its own
  ## limit, which ends the connection) or from the last sign that the peer was still
  ## taking an upload out of the kernel's buffer, whichever came last. Nothing else that
  ## is sent renews it. Windows and the BSDs do not say what is left in that buffer, so
  ## there the limit runs from the last write that had to wait; macOS sees the peer take
  ## data in steps only, as its receive window opens (up to a few hundred KB).
  ms, over: int
  sends: Progress
  ends: MonoTime

proc startRead*(waits: ref SendWaits, fd: SocketHandle, ms: int): ReadLimit
    {.raises: [].} =
  ReadLimit(ms: ms, over: if waits.isNil: 0 else: waits.over, sends: look(waits, fd),
            ends: deadlineAfter(ms))

proc waitMs*(r: ReadLimit): int {.raises: [].} =
  ## How long to wait before asking `expired` again.
  result = max(int((r.ends - getMonoTime()).inMilliseconds) + 1, 1)
  if r.sends.backlog: result = min(result, r.ms div 4 + 1)   # to see when it is gone

proc due*(r: ReadLimit): bool {.raises: [].} =
  ## Whether `expired` has anything new to say.
  r.sends.backlog or getMonoTime() >= r.ends

proc expired*(r: var ReadLimit, waits: ref SendWaits, fd: SocketHandle): bool
    {.raises: [].} =
  ## Whether the limit is up. Call it after each wait that brought nothing.
  let over = if waits.isNil: 0 else: waits.over
  if r.sends.uploading(waits, fd) or over != r.over or
     (not waits.isNil and waits.waiting > 0):
    r.over = over
    r.ends = deadlineAfter(r.ms)
  getMonoTime() >= r.ends

proc renew*(r: var ReadLimit, ms: int) {.raises: [].} = r.ends = deadlineAfter(ms)
  ## Let it run for `ms` more.

type SendLimit* = object
  ## When a write has waited for too long: once the peer has taken nothing for `ms`,
  ## counted from the last time it was seen to take something. 0 is no limit.
  ms: int
  sends: Progress
  ends: MonoTime

proc startSend*(waits: ref SendWaits, fd: SocketHandle, ms: int): SendLimit
    {.raises: [].} =
  SendLimit(ms: ms, sends: look(waits, fd), ends: deadlineAfter(ms))

proc waitMs*(s: SendLimit): int {.raises: [].} =
  ## How long to wait before asking `stalled` again; -1 for as long as it takes. Not the
  ## whole limit, or the last progress would be noticed only when that is up, and a peer
  ## that then stopped would get nearly two.
  if s.ms <= 0: -1
  else: clamp(int((s.ends - getMonoTime()).inMilliseconds) + 1, 1, s.ms div 4 + 1)

proc stalled*(s: var SendLimit, waits: ref SendWaits, fd: SocketHandle): bool
    {.raises: [].} =
  ## Whether the limit is up. Call it after each wait that brought nothing.
  if s.ms <= 0: return false
  if s.sends.progressed(waits, fd): s.ends = deadlineAfter(s.ms)
  getMonoTime() >= s.ends

type SendWait* = object
  ## One wait of a writer for room.
  since: MonoTime
  small: bool        ## too small to say anything by itself, so not in `waiting`
  size: int          ## of a small one

proc beginWait*(waits: ref SendWaits, size = high(int)): SendWait {.raises: [].} =
  ## `size` is that of the whole write. It matters only where a write waits even if
  ## there is room: on a busy machine the wait of a ping can then take any time, and
  ## pings must not keep a read alive that nobody answers.
  when quickWaitMs > 0:
    result.since = getMonoTime()
    if waits.small + min(size, chatter + 1) <= chatter:
      result.small = true
      result.size = size
      return
  inc waits.waiting

proc endWait*(waits: ref SendWaits, w: SendWait) {.raises: [].} =
  when quickWaitMs > 0:
    let quick = (getMonoTime() - w.since).inMilliseconds < quickWaitMs
    if w.small:
      if not quick: waits.small += w.size    # many of them are an upload after all
      return
    dec waits.waiting
    if quick: return
    waits.small = 0
  else: dec waits.waiting
  inc waits.over
