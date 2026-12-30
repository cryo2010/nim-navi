## Looks up the addresses of a host, without waiting longer than the caller wants (#510).
##
## The system's `getaddrinfo` cannot be interrupted and blocks for as long as the name
## servers stay silent, which is up to half a minute. So it runs on threads of navi's own,
## and the caller waits for an answer, on the sync client with a limit, on the async ones
## through the event loop. A caller that has waited long enough walks away. The lookup it
## leaves behind ends when the system says so. Whoever asks for the same name shares a lookup
## that has only just begun. Later they get another, as the first may wait for a datagram
## that was lost, but a name has at most three: a client can go on trying a silent name.
##
## Without threads (`--threads:off`) a lookup blocks, as `getaddrinfo` does.

import std/nativesockets
import std/monotimes
from std/times import inMilliseconds
from std/strutils import startsWith
import ./happyeyeballs, ./readiness, ./timing
import ../core/iplit
when defined(windows):
  import std/winlean
  from std/os import osErrorMsg, osLastError, raiseOSError, OSErrorCode
else:
  import std/posix
  from std/os import osErrorMsg, osLastError, raiseOSError, OSErrorCode

type Found* = tuple
  ips: seq[string]    ## numeric, in the resolver's order (RFC 6724), but with the address
                      ## families alternating for Happy Eyeballs
  why: string         ## why there are none, or ""

proc unresolved*(host, why: string): ref IOError =
  newException(IOError, "navi: could not resolve " & host & ": " & why)

type Answer = object
  ## What `getaddrinfo` says. Owns `first`.
  status, sysError: cint
  first: ptr AddrInfo

proc ask(host: cstring): Answer {.raises: [].} =
  ## Blocks. Runs on threads that end, so it must not allocate from Nim's heap: what a
  ## thread has of that is lost with it (Nim 2.2.10).
  var hints = AddrInfo(ai_family: toInt(AF_UNSPEC), ai_socktype: toInt(SOCK_STREAM),
                       ai_protocol: toInt(IPPROTO_TCP))
  # Not std's `getAddrInfo`: its error starts with whatever `errno` was left at.
  result.status = getaddrinfo(host, nil, addr hints, result.first)
  when defined(posix):
    if result.status == EAI_SYSTEM: result.sysError = errno

proc found(answer: Answer): Found {.raises: [].} =
  if answer.status != 0:
    when defined(windows): result.why = osErrorMsg(OSErrorCode(answer.status))
    else:
      result.why = if answer.status == EAI_SYSTEM: osErrorMsg(OSErrorCode(answer.sysError))
                   else: $gai_strerror(answer.status)
    return
  var it = answer.first
  while it != nil:
    # Into a buffer of our own. The overload that returns the string formats IPv4 with
    # `inet_ntoa`, whose static buffer all threads share on macOS and musl: another
    # thread at it (any `accept` does) garbled the address, or put its own there, and
    # the connection went to that one.
    var ip = newString(46)
    try: {.cast(raises: [CatchableError]).}: getAddrString(it.ai_addr, ip)   # for Windows
    except CatchableError as e: return (@[], e.msg)
    result.ips.add ip
    it = it.ai_next
  result.ips = interleaveFamilies(result.ips)
  if result.ips.len == 0: result.why = "it has no address"

proc blockingLookup(host: string): Found {.raises: [].} =
  let answer = ask(host.cstring)
  result = answer.found
  if answer.first != nil: freeaddrinfo(answer.first)

proc isLiteral(host: string): bool =
  var ip: IpLiteral
  not host.startsWith('[') and parseIpLiteral(host, ip)

when compileOption("threads"):
  import std/locks
  from system/ansi_c import c_malloc, c_free

  const
    maxWanted = 64
      ## How many lookups can block at a time that somebody waits for. The others wait for
      ## their turn. Those that were given up do not count: silent names would stop the rest.
    maxResolvers = 512
      ## How many threads there can be, with those that were given up.
    maxIdle = 4       ## how many threads stay for the next lookup
    maxPerName = 3    ## how many lookups of one name can be under way
    joinMs = 1_000    ## how old a lookup may be for another caller to share it

  # What the threads share lives in C's heap: a caller's thread, and with it Nim's heap for
  # that thread, may be gone before the lookup is.
  type
    WakeProc* = proc(arg: pointer) {.nimcall, gcsafe, raises: [].}
    Lookup = object
      next: ptr Lookup
      tickets: ptr Ticket
      running, done: bool
      since: MonoTime           ## when it was `running`
      host: cstring
      answer: Answer            ## once `done`
    Ticket* = object
      ## A caller that waits for a lookup.
      next: ptr Ticket
      lookup: ptr Lookup
      wake: WakeProc
      arg: pointer

  var
    lock: Lock                  ## guards all below
    work: Cond
    lookups: ptr Lookup         ## under way or queued, the oldest first
    queued: int
    wanted: int                 ## how many that run have tickets
    started, idle: int          ## the threads, and those of them that look nothing up
    resolvers: array[maxResolvers, Thread[int]]
    taken: array[maxResolvers, bool]
    ended = -1                  ## the last thread that ended, for the next one to join
      # The others are not joined: the process may end while the system still waits for an
      # answer.

  initLock(lock)
  initCond(work)

  proc toC(s: string): cstring =
    let copy = c_malloc(csize_t(s.len + 1))
    copyMem(copy, s.cstring, s.len + 1)
    cast[cstring](copy)

  proc free(l: ptr Lookup) =
    c_free(l.host)
    if l.answer.first != nil: freeaddrinfo(l.answer.first)
    c_free(l)

  proc unlink[T](list: var ptr T, item: ptr T) =
    var at = addr list
    while at[] != item: at = addr at[].next
    at[] = item.next

  proc canStart(): int =
    ## How many of the queued lookups may start.
    max(0, min(queued, maxWanted - wanted))

  proc resolverLoop(self: int) {.thread.} =
    acquire(lock)
    while true:
      if canStart() == 0:
        if idle > maxIdle: break
        wait(work, lock)
        continue
      var l = lookups
      while l.running: l = l.next
      l.running = true
      l.since = getMonoTime()
      dec queued
      inc wanted
      dec idle
      release(lock)
      let answer = ask(l.host)
      acquire(lock)
      inc idle
      l.answer = answer
      l.done = true
      unlink(lookups, l)        # whoever asks from now on gets a fresh answer
      if l.tickets == nil: free(l)
      else:
        dec wanted
        var t = l.tickets
        while t != nil:
          t.wake(t.arg)
          t = t.next
    dec idle
    dec started
    let before = ended
    ended = self
    release(lock)
    if before >= 0:
      joinThread(resolvers[before])
      withLock lock: taken[before] = false

  proc startResolver() =
    ## Raises when the system has no thread left.
    let slot = taken.find(false)
    if slot < 0: return
    when defined(posix):
      # The program's signals are for its own threads.
      var all, before: Sigset
      discard sigfillset(all)
      discard pthread_sigmask(SIG_SETMASK, all, before)
      defer:
        var ignored: Sigset
        discard pthread_sigmask(SIG_SETMASK, before, ignored)
    createThread(resolvers[slot], resolverLoop, slot)
    taken[slot] = true
    inc started
    inc idle

  proc startQueued() =
    ## To be called when there is more to look up, or more that may start.
    let n = canStart()
    if n == 0: return
    signal(work)
    if n > idle:
      try: startResolver()
      except CatchableError:
        if started == 0: raise          # else one of the others gets to it

  when defined(posix):
    proc pthread_atfork(prepare, parent, child: proc() {.noconv.}): cint
      {.importc, header: "<pthread.h>".}

    proc forked() {.noconv.} =
      ## The threads are not in the child, and the lock may be held for good.
      initLock(lock)
      initCond(work)
      lookups = nil
      queued = 0
      wanted = 0
      started = 0
      idle = 0
      reset(taken)
      ended = -1

  proc startLookup*(host: string, wake: WakeProc, arg: pointer): ptr Ticket =
    ## Ask for the addresses of `host`. Once they are known, `wake(arg)` is called on
    ## another thread: from there it may only wake the caller. It is not called any more
    ## after `takeFound` or `drop`, one of which has to follow.
    {.cast(gcsafe).}:
      acquire(lock)
      defer: release(lock)
      var last, l: ptr Lookup           # the last in the list, and of this name
      var same = 0
      var at = lookups
      while at != nil:
        if at.host == host.cstring:
          l = at
          inc same
        last = at
        at = at.next
      if l == nil or l.running and same < maxPerName and
          (getMonoTime() - l.since).inMilliseconds >= joinMs:
        when defined(posix):
          var once {.global.}: bool
          if not once:
            once = true
            discard pthread_atfork(nil, nil, forked)
        l = cast[ptr Lookup](c_malloc(csize_t(sizeof(Lookup))))
        l[] = Lookup(host: toC(host))
        if last == nil: lookups = l else: last.next = l
        inc queued
        try: startQueued()
        except CatchableError:
          unlink(lookups, l)
          dec queued
          free(l)
          raise
      elif l.running and l.tickets == nil: inc wanted
      result = cast[ptr Ticket](c_malloc(csize_t(sizeof(Ticket))))
      result[] = Ticket(next: l.tickets, lookup: l, wake: wake, arg: arg)
      l.tickets = result

  proc leave(t: ptr Ticket) =
    let l = t.lookup
    unlink(l.tickets, t)
    c_free(t)
    if l.tickets != nil: return
    if l.done: free(l)
    elif l.running:             # goes on, and makes room for another
      dec wanted
      try: startQueued()
      except CatchableError: discard    # there is a thread: this lookup's
    else:                       # still queued, and nobody wants it any more
      unlink(lookups, l)
      dec queued
      free(l)

  proc drop*(t: ptr Ticket): bool {.discardable.} =
    ## Stop waiting. False if there was an answer already, and so `wake` was called.
    {.cast(gcsafe).}:
      withLock lock:
        result = not t.lookup.done
        leave(t)

  proc takeFound*(t: ptr Ticket): Found =
    ## The answer, to be called once `wake` was.
    {.cast(gcsafe).}:
      withLock lock:
        result = t.lookup.answer.found
        leave(t)

  proc boundedLookup(host: string, ms: int): Found =
    when defined(windows):
      let event = createEvent(nil, 0, 0, nil)
      if event == 0: raiseOSError(osLastError())
      defer: discard closeHandle(event)
      let t = startLookup(host, (proc(arg: pointer) {.nimcall, gcsafe, raises: [].} =
        discard setEvent(cast[Handle](arg))), cast[pointer](event))
      if waitForSingleObject(event, ms.int32) == WAIT_OBJECT_0: return takeFound(t)
      drop(t)
    else:
      var ends: array[2, cint]
      if pipe(ends) != 0: raiseOSError(osLastError())
      defer:
        for fd in ends: discard close(fd)
      for fd in ends: discard fcntl(fd, F_SETFD, FD_CLOEXEC)
      let t = startLookup(host, (proc(arg: pointer) {.nimcall, gcsafe, raises: [].} =
        discard write(cast[int](arg).cint, cstring"!", 1)), cast[pointer](ends[1].int))
      var got = false
      try:
        var pfd = initPollFd(ends[0].SocketHandle, pollRead)
        got = pollWait(addr pfd, 1, ms) > 0
      finally:
        if not got: drop(t)
      if got: return takeFound(t)
    result.why = "no answer within " & $ms & " ms"

proc lookupAtOnce*(host: string, found: var Found): bool {.raises: [].} =
  ## Whether `host` needs no thread: it is an address, or there are no threads.
  if isLiteral(host): found.ips = @[host]
  elif not compileOption("threads"): found = blockingLookup(host)
  else: return false
  true

proc lookUp*(host: string, ms = 0): Found =
  ## The addresses of `host`, for a caller that may block. Gives up after `ms`, if that is
  ## not 0.
  if lookupAtOnce(host, result): return
  when compileOption("threads"):
    if ms > 0: return boundedLookup(host, clamp(ms, 1, maxBudgetMs))
  blockingLookup(host)
