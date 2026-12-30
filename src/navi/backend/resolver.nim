## Looks up the addresses of a host, without waiting longer than the caller wants (#510).
##
## The system's `getaddrinfo` cannot be interrupted and blocks for as long as the name
## servers stay silent, which is up to half a minute. So it runs on threads of navi's own,
## and the caller waits for an answer, on the sync client with a limit, on the async ones
## through the event loop. A caller that has waited long enough walks away. The lookup it
## leaves behind ends when the system says so, and serves whoever asks for the same name in
## the meantime: a client that keeps trying a silent name has one lookup under way.
##
## Without threads (`--threads:off`) a lookup blocks, as `getaddrinfo` does.

import std/nativesockets
from std/strutils import split, startsWith
import ./happyeyeballs, ./readiness, ./timing
import ../core/iplit
when defined(windows):
  import std/winlean
  from std/os import osErrorMsg, osLastError, raiseOSError, OSErrorCode
else:
  import std/posix
  from std/os import osErrorMsg, osLastError, raiseOSError

type Found* = tuple
  ips: seq[string]    ## numeric, in the resolver's order (RFC 6724), but with the address
                      ## families alternating for Happy Eyeballs
  why: string         ## why there are none, or ""

proc unresolved*(host, why: string): ref IOError =
  newException(IOError, "navi: could not resolve " & host & ": " & why)

proc blockingLookup(host: string): Found {.raises: [].} =
  var hints = AddrInfo(ai_family: toInt(AF_UNSPEC), ai_socktype: toInt(SOCK_STREAM),
                       ai_protocol: toInt(IPPROTO_TCP))
  var first: ptr AddrInfo
  # Not std's `getAddrInfo`: its error starts with whatever `errno` was left at.
  let status = getaddrinfo(host.cstring, nil, addr hints, first)
  if status != 0:
    when defined(windows): result.why = osErrorMsg(OSErrorCode(status))
    else:
      result.why = if status == EAI_SYSTEM: osErrorMsg(osLastError())
                   else: $gai_strerror(status)
    return
  defer: freeaddrinfo(first)
  var it = first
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

proc isLiteral(host: string): bool =
  var ip: IpLiteral
  not host.startsWith('[') and parseIpLiteral(host, ip)

when compileOption("threads"):
  import std/locks
  from system/ansi_c import c_malloc, c_free

  const maxResolvers = 64
    ## How many lookups can block at a time. The others wait for their turn.

  # What the threads share lives in C's heap: a caller's thread, and with it Nim's heap for
  # that thread, may be gone before the lookup is.
  type
    WakeProc* = proc(arg: pointer) {.nimcall, gcsafe, raises: [].}
    Lookup = object
      next: ptr Lookup
      tickets: ptr Ticket
      running, done, failed: bool
      host, answer: cstring     ## the answer: addresses separated by spaces, or the error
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
    queued, idle, started: int
    resolvers: array[maxResolvers, Thread[void]]
      ## Never joined: the process may end while the system still waits for an answer.

  initLock(lock)
  initCond(work)

  proc toC(s: string): cstring =
    let copy = c_malloc(csize_t(s.len + 1))
    copyMem(copy, s.cstring, s.len + 1)
    cast[cstring](copy)

  proc free(l: ptr Lookup) =
    c_free(l.host)
    if l.answer != nil: c_free(l.answer)
    c_free(l)

  proc unlink[T](list: var ptr T, item: ptr T) =
    var at = addr list
    while at[] != item: at = addr at[].next
    at[] = item.next

  proc resolverLoop() {.thread.} =
    acquire(lock)
    while true:
      while queued == 0:
        inc idle
        wait(work, lock)
        dec idle
      var l = lookups
      while l.running: l = l.next
      l.running = true
      dec queued
      release(lock)
      var answer: cstring
      var failed = false
      block:
        let found = blockingLookup($l.host)
        failed = found.why.len > 0
        var text = found.why
        for i, ip in found.ips:
          if i > 0: text.add ' '
          text.add ip
        answer = toC(text)
      acquire(lock)
      l.answer = answer
      l.failed = failed
      l.done = true
      unlink(lookups, l)        # whoever asks from now on gets a fresh answer
      if l.tickets == nil: free(l)
      else:
        var t = l.tickets
        while t != nil:
          t.wake(t.arg)
          t = t.next

  proc startResolver() =
    ## Raises when the system has no thread left.
    when defined(posix):
      # The program's signals are for its own threads.
      var all, before: Sigset
      discard sigfillset(all)
      discard pthread_sigmask(SIG_SETMASK, all, before)
      defer:
        var ignored: Sigset
        discard pthread_sigmask(SIG_SETMASK, before, ignored)
    createThread(resolvers[started], resolverLoop)
    inc started

  when defined(posix):
    proc pthread_atfork(prepare, parent, child: proc() {.noconv.}): cint
      {.importc, header: "<pthread.h>".}

    proc forked() {.noconv.} =
      ## The threads are not in the child, and the lock may be held for good.
      initLock(lock)
      initCond(work)
      lookups = nil
      queued = 0
      idle = 0
      started = 0

  proc startLookup*(host: string, wake: WakeProc, arg: pointer): ptr Ticket =
    ## Ask for the addresses of `host`. Once they are known, `wake(arg)` is called on
    ## another thread: from there it may only wake the caller. It is not called any more
    ## after `takeFound` or `drop`, one of which has to follow.
    {.cast(gcsafe).}:
      acquire(lock)
      defer: release(lock)
      var l = lookups
      var last: ptr Lookup
      while l != nil and l.host != host.cstring:
        last = l
        l = l.next
      if l == nil:
        if queued >= idle and started < maxResolvers:
          when defined(posix):
            var once {.global.}: bool
            if not once:
              once = true
              discard pthread_atfork(nil, nil, forked)
          try: startResolver()
          except CatchableError:
            if started == 0: raise      # else one of the others gets to it
        l = cast[ptr Lookup](c_malloc(csize_t(sizeof(Lookup))))
        l[] = Lookup(host: toC(host))
        if last == nil: lookups = l else: last.next = l
        inc queued
        signal(work)
      result = cast[ptr Ticket](c_malloc(csize_t(sizeof(Ticket))))
      result[] = Ticket(next: l.tickets, lookup: l, wake: wake, arg: arg)
      l.tickets = result

  proc leave(t: ptr Ticket) =
    let l = t.lookup
    unlink(l.tickets, t)
    c_free(t)
    if l.tickets != nil: return
    if l.done: free(l)
    elif not l.running:         # still queued, and nobody wants it any more
      unlink(lookups, l)
      dec queued
      free(l)

  proc drop*(t: ptr Ticket) =
    ## Stop waiting.
    {.cast(gcsafe).}:
      withLock lock: leave(t)

  proc takeFound*(t: ptr Ticket): Found =
    ## The answer, to be called once `wake` was.
    {.cast(gcsafe).}:
      withLock lock:
        let answer = $t.lookup.answer
        if t.lookup.failed: result.why = answer else: result.ips = answer.split(' ')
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
