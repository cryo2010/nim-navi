## Readiness of a socket: poll(2) on POSIX, WSAPoll on Windows; never select(2).
## select FD_SETs the raw descriptor into a fixed 1024-bit fd_set with no range check,
## so a socket that landed above FD_SETSIZE -- routine in a process already holding
## ~1024 descriptors under a raised RLIMIT_NOFILE -- aborts the process on fortified
## builds, smashes the stack otherwise, or fails with EINVAL. And because every call
## site only tested `> 0`, that -1 was indistinguishable from an expiry and turned a
## ready connection into a bogus read/connect timeout (issue #429). poll takes the
## descriptor as a plain int, so it has no such ceiling, and a genuine failure raises
## here instead of being swallowed as a timeout.

import std/[nativesockets, monotimes, times, os]
import ./timing
when defined(windows):
  import std/winlean
else:
  import std/posix

when defined(windows):
  # winlean carries no WSAPoll binding, so declare it against ws2_32 the way
  # winlean declares the rest of Winsock (Vista and later export it).
  type
    PollFd* {.pure, final.} = object
      fd*: SocketHandle
      events*: cshort
      revents*: cshort
  const
    pollRead* = cshort(0x0100)   # POLLRDNORM; WSAPoll's POLLIN is RDNORM|RDBAND
    pollWrite* = cshort(0x0010)  # POLLWRNORM
    pollFail* = cshort(0x0001) or cshort(0x0002) or cshort(0x0004)  # ERR|HUP|NVAL
  proc wsaPoll(fds: ptr PollFd, nfds: culong, timeout: cint): cint {.
    stdcall, importc: "WSAPoll", dynlib: "ws2_32.dll".}
else:
  type PollFd* = TPollfd
  # The POLL* symbols are plain consts on Linux but importc'd vars on the BSDs
  # and macOS, so these are templates rather than consts.
  template pollRead*: cshort = POLLIN
  template pollWrite*: cshort = POLLOUT
  template pollFail*: cshort = POLLERR or POLLHUP or POLLNVAL

proc initPollFd*(fd: SocketHandle, events: cshort): PollFd {.inline.} =
  when defined(windows): PollFd(fd: fd, events: events, revents: 0)
  else: PollFd(fd: cint(fd), events: events, revents: 0)

proc pollWait*(fds: ptr PollFd, n, ms: int): int =
  ## One readiness wait over `n` descriptors: the count that became ready, or 0
  ## when the wait expired. `ms` == 0 returns at once and `ms` < 0 blocks
  ## indefinitely -- the timeout semantics the select-based waits had. A real
  ## failure raises IOError rather than passing for an expiry; EINTR is retried
  ## with whatever is left of the budget. Callers pass a stack `PollFd` (or the
  ## Happy-Eyeballs buffer), so a wait allocates nothing.
  let timeout = if ms < 0: -1 else: ms
  when defined(windows):
    result = wsaPoll(fds, culong(n), cint(timeout)).int
    if result < 0:
      raise newException(IOError,
        "navi: WSAPoll failed: " & osErrorMsg(osLastError()))
  else:
    var left = timeout
    var deadline: MonoTime
    if left > 0: deadline = getMonoTime() + initDuration(milliseconds = left)
    while true:
      result = posix.poll(fds, Tnfds(n), cint(left)).int
      if result >= 0: return
      if errno != EINTR:
        raise newException(IOError,
          "navi: poll failed: " & osErrorMsg(osLastError()))
      if left == 0: return 0              # interrupted, nothing left to wait
      if left > 0:
        left = remainingMs(deadline)      # retry with the remaining time
        if left <= 0: return 0

proc readableNow*(fd: SocketHandle): bool {.raises: [].} =
  ## Whether a read of `fd` would return at once: with bytes, the end of the stream or
  ## an error. Never waits. A failure of the poll itself counts as readable too.
  try:
    var pfd = initPollFd(fd, pollRead)
    pollWait(addr pfd, 1, 0) > 0
  except CatchableError: true
