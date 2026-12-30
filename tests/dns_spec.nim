## Shared spec: name servers that do not answer (#510). Instantiated by test_dns*.nim,
## which import a client and define `backendName` and `sync(x)` (await `x`, or just `x`).
## Not named `t*`, so the runner does not compile it alone.
##
## POSIX, as the lookup is replaced by one that waits (support_dns.c).

{.compile: "support_dns.c".}
proc answerDns(on: cint) {.importc: "navi_test_dns_answer", cdecl.}
proc asked(): cint {.importc: "navi_test_dns_asked", cdecl.}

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

suite "a name server that does not answer, " & backendName:
  test "a lookup should end with the caller's time, and serve the next caller":
    answerDns(0)
    let api = bounded(connect = 30)
    let before = asked()
    check "timed out" in api.whyNot("http://silent-1.test/")
    let fds = openFds()
    for _ in 1 .. 10: check "timed out" in api.whyNot("http://silent-1.test/")
    check asked() == before + 1
    check openFds() <= fds
    let peer = startHeads(answer(200, body = "hello"))
    api.config.timeouts.connect = 5_000
    answerDns(1)
    let r = sync api.get("http://silent-1.test:" & $peer.port & "/")
    check r.text == "hello"
    discard peer.finish()
    sync api.close()

  test "the total timeout and a proxy's name should be covered":
    answerDns(0)
    for connect in [0, 60_000]:
      let api = bounded(connect, total = 30)
      check "timed out" in api.whyNot("http://silent-2.test/")
      sync api.close()
    let api = bounded(connect = 30, proxy = "http://silent-3.test:1")
    check "timed out" in api.whyNot("http://127.0.0.1:1/")
    sync api.close()
    answerDns(1)

  test "more silent names than threads should not lose anybody":
    answerDns(0)
    let api = bounded(connect = 1)
    for i in 1 .. 100: check "timed out" in api.whyNot("http://silent-n" & $i & ".test/")
    answerDns(1)
    let peer = startHeads(answer(200, body = "hello"))
    api.config.timeouts.connect = 5_000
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
      answerDns(0)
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
    test "a forked child should have its own":
      # The parent's do not exist there, however many it counts.
      check lookUp("localhost", 5_000).ips.len > 0
      let child = fork()
      if child == 0: exitnow(if lookUp("localhost", 5_000).ips.len > 0: 0 else: 1)
      var status: cint
      check waitpid(child, status, 0) == child
      check status == 0
