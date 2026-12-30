## Shared spec: name servers that do not answer (#510). Instantiated by test_dns*.nim,
## which import a client and define `backendName` and `sync(x)` (await `x`, or just `x`).
## Not named `t*`, so the runner does not compile it alone.
##
## POSIX, as the lookup is replaced by one that waits (support_dns.c).

{.compile: "support_dns.c".}
proc answerDns(on: cint) {.importc: "navi_test_dns_answer", cdecl.}
proc asked(): cint {.importc: "navi_test_dns_asked", cdecl.}
proc blocksSignals(): cint {.importc: "navi_test_dns_blocks_signals", cdecl.}

proc openFds(): int =
  for fd in 0.cint ..< 1024.cint:
    if fcntl(fd, F_GETFD) != -1: inc result

proc whyNot(api: Navi, url: string, cancel: CancelToken = nil): string =
  try: discard sync api.get(url, cancel = cancel)
  except CatchableError as e: result = $e.name & ": " & e.msg

proc bounded(connect = 0, total = 0, proxy = ""): Navi =
  var cfg = initNaviConfig()
  cfg.retry.limit = 0
  cfg.timeouts.connect = connect
  cfg.timeouts.total = total
  cfg.proxy = proxy
  newNavi(cfg)

privateAccess(Lookup)

proc age() =
  ## Make the lookups under way old enough that nobody shares them any more.
  withLock lock:
    var l = lookups
    while l != nil:
      l.since = l.since - initDuration(milliseconds = joinMs)
      l = l.next

proc silence() =
  ## No answers from now on. The lookups of the test before, which may have been this one
  ## (`checkmate --loop-in-process`), end first: who asks for the same name would share them.
  answerDns(1)
  for _ in 1 .. 5_000:
    var ended: bool
    withLock lock: ended = lookups == nil
    if ended: break
    discard poll(nil, 0, 1)
  answerDns(0)

suite "a name server that does not answer, " & backendName:
  test "a lookup should end with the caller's time, and serve the next caller":
    silence()
    let api = bounded(connect = 30)
    let before = asked()
    check "timed out" in api.whyNot("http://silent-1.test/")
    let fds = openFds()
    for _ in 1 .. 10: check "timed out" in api.whyNot("http://silent-1.test/")
    check asked() in before + 1 .. before + maxPerName      # one, on a machine that is quick
    check openFds() <= fds
    let peer = startHeads(answer(200, body = "hello"))
    api.config.timeouts.connect = 5_000
    answerDns(1)
    let r = sync api.get("http://silent-1.test:" & $peer.port & "/")
    check r.text == "hello"
    discard peer.finish()
    sync api.close()

  test "a datagram that was lost should not fail the next tries as well":
    silence()
    let peer = startHeads(answer(200, body = "hello"))
    let api = bounded(connect = 100)
    let url = "http://lost.test:" & $peer.port & "/"
    check "timed out" in api.whyNot(url)
    age()
    api.config.timeouts.connect = 5_000
    check (sync api.get(url)).text == "hello"
    discard peer.finish()
    sync api.close()
    answerDns(1)

  test "the total timeout and a proxy's name should be covered":
    silence()
    for connect in [0, 60_000]:
      let api = bounded(connect, total = 30)
      check "timed out" in api.whyNot("http://silent-2.test/")
      sync api.close()
    let api = bounded(connect = 30, proxy = "http://silent-3.test:1")
    check "timed out" in api.whyNot("http://127.0.0.1:1/")
    sync api.close()
    answerDns(1)

  test "the lookup for a redirect should get what the first request left of the limit":
    silence()
    let slow = startHops() & "/slow-to-name"
    for streamed in [false, true]:
      let api = bounded(connect = 60_000, total = if streamed: 0 else: 2_000)
      if streamed: api.config.timeouts.attempt = 2_000
      let start = getMonoTime()
      if streamed:
        expect TimeoutError: discard sync api.stream(GET, slow)
      else: check "timed out" in api.whyNot(slow)
      check (getMonoTime() - start).inMilliseconds in 1_900'i64 .. 3_200'i64   # not 3500
      sync api.close()
    answerDns(1)

  test "many silent names should not hold up the others, or lose anybody":
    silence()
    let api = bounded(connect = 1)
    for i in 1 .. 100: check "timed out" in api.whyNot("http://silent-n" & $i & ".test/")
    api.config.timeouts.connect = 5_000
    check "could not resolve" in api.whyNot("http://missing.test/")
    answerDns(1)
    let peer = startHeads(answer(200, body = "hello"))
    check (sync api.get("http://silent-n100.test:" & $peer.port & "/")).text == "hello"
    discard peer.finish()
    sync api.close()

  test "a name that does not exist should be reported as that":
    let api = bounded(connect = 5_000)
    let why = api.whyNot("http://missing.test/")
    checkpoint why
    check "could not resolve missing.test: " & $gai_strerror(EAI_NONAME) in why
    check "in progress" notin why             # what errno was left at
    sync api.close()

  when declared(givenUpLater):
    test "the event loop should go on, and a cancel or a close should end the wait":
      silence()
      let api = bounded()
      let token = newCancelToken()
      givenUpLater(token)                     # which takes a turn of the loop
      check "RequestCancelledError" in api.whyNot("http://silent-4.test/", token)
      let fds = openFds()
      let request = api.get("http://silent-4.test/")
      sync api.close()
      var closed = false
      try: discard sync request
      except ClientClosedError: closed = true
      check closed
      check openFds() <= fds
      answerDns(1)

when backendName == "sync":
  suite "the threads that look names up":
    proc ignore(arg: pointer) {.nimcall, gcsafe, raises: [].} = discard
    proc ask(name: string): ptr Ticket = startLookup(name, ignore, nil)
    proc settled(cond: proc(): bool): bool =
      ## Whether `cond` holds, and still does a little later.
      for _ in 1 .. 2000:
        if cond():
          discard poll(nil, 0, 30)
          return cond()
        discard poll(nil, 0, 5)
    proc threads(): int = withLock lock: result = started

    test "a silent name should have three lookups at most":
      silence()
      let before = asked()
      var tickets: seq[ptr Ticket]
      for i in 1 .. 6:
        tickets.add ask("silent-again.test")
        check settled(proc(): bool = asked() == before + min(i, maxPerName))
        age()
      for t in tickets: drop(t)
      answerDns(1)

    test "64 lookups should run at a time, not counting those that were given up":
      silence()
      let before = asked()
      var tickets: seq[ptr Ticket]
      for i in 1 .. maxWanted + 10: tickets.add ask("silent-w" & $i & ".test")
      check settled(proc(): bool = asked() == before + maxWanted)
      check queued == 10
      let late = ask("silent-late.test")
      check queued == 11
      drop(late)                                  # which leaves the queue
      check queued == 10
      for i in 0 .. 5: drop(tickets[i])           # each makes room for one
      check settled(proc(): bool = asked() == before + maxWanted + 6)
      # Wanted again, so it counts again.
      let again = ask("silent-w1.test")
      drop(tickets[6])
      check settled(proc(): bool = asked() == before + maxWanted + 6)
      drop(again)
      check settled(proc(): bool = asked() == before + maxWanted + 7)
      for t in tickets[7 .. ^1]: drop(t)
      answerDns(1)
      check settled(proc(): bool = threads() <= maxIdle and lookups == nil)
      check wanted == 0 and queued == 0

    test "signals should be left to the program's own threads":
      let before = asked()
      let asker = ask("silent-signals.test")
      check settled(proc(): bool = asked() == before + 1)
      check blocksSignals() == 1
      drop(asker)
      var none, mine: Sigset
      discard sigemptyset(none)
      discard pthread_sigmask(SIG_BLOCK, none, mine)
      check sigismember(mine, SIGTERM) == 0      # and the caller has its own back

    test "there should be 512 threads at most, and few once they are idle":
      silence()
      let before = asked()
      var last: ptr Ticket
      for i in 1 .. maxResolvers + 50:
        if last != nil: drop(last)
        last = ask("silent-t" & $i & ".test")
        for _ in 1 .. (if i <= maxResolvers - 5: 2000 else: 1):
          if asked() == before + i: break
          discard poll(nil, 0, 1)
      check asked() >= before + maxResolvers - 5
      check threads() <= maxResolvers
      check asked() <= before + maxResolvers
      answerDns(1)
      check settled(proc(): bool = threads() <= maxIdle and lookups == nil)

    when defined(linux) and not defined(useMalloc):
      test "a thread that ends should leave nothing of Nim's heap behind":
        proc rssKiB(): int =
          for line in lines("/proc/self/status"):
            if line.startsWith("VmRSS:"): return parseInt(line.splitWhitespace[1])
        proc bursts(n: int) =
          for _ in 1 .. n:
            var tickets: seq[ptr Ticket]
            for i in 1 .. 40: tickets.add ask("silent-h" & $i & ".test")
            while lookups != nil: discard poll(nil, 0, 1)
            for t in tickets: discard takeFound(t)
        bursts(20)
        let before = rssKiB()
        bursts(100)                              # it was 500 KiB for each
        check rssKiB() - before < 16 * 1024

    test "a forked child should have its own":
      # The parent's do not exist there, however many it counts.
      check lookUp("localhost", 5_000).ips.len > 0
      let child = fork()
      if child == 0: exitnow(if lookUp("localhost", 5_000).ips.len > 0: 0 else: 1)
      var status: cint
      check waitpid(child, status, 0) == child
      check status == 0
