## Shared spec: connects that come to nothing. Instantiated by test_dead_address*.nim, which
## import a client and define `backendName` and `sync(x)` (await `x`, or just `x`). Not
## named `t*`, so the runner does not compile it alone.

when defined(posix):
  import std/posix
  proc openFds(): int =
    for fd in 0.cint ..< 1024.cint:
      if fcntl(fd, F_GETFD) != -1: inc result

proc whyNot(api: Navi, url: string, cancel: CancelToken = nil): string =
  try: discard sync api.get(url, cancel = cancel)
  except CatchableError as e: result = $e.name & ": " & e.msg

type Silent = object
  ## A port that takes no more connections and refuses none, like an address whose
  ## packets are dropped.
  listener: Socket
  fillers: seq[SocketHandle]
  port: int

proc silent(): Silent =
  ## Its backlog is full. Windows refuses then, so there `fillers` stays short.
  result.listener = newSocket()
  result.listener.bindAddr(Port(0), "127.0.0.1")
  result.listener.listen(1)
  result.port = result.listener.getLocalAddr()[1].int
  for _ in 1 .. 300:
    let fd = createNativeSocket()
    fd.setBlocking(false)
    let ai = getAddrInfo("127.0.0.1", Port(result.port))
    discard nativesockets.connect(fd, ai.ai_addr, ai.ai_addrlen.SockLen)
    freeAddrInfo(ai)
    result.fillers.add fd
    var writable = @[fd]
    if selectWrite(writable, 200) == 0: return         # this one waits, as will the next
  doAssert false, "the backlog never filled up"

proc close(s: Silent) =
  for fd in s.fillers: fd.close()
  s.listener.close()

suite "an address that does not connect, " & backendName:
  test "a refused connect should say so":
    let gone = newSocket()
    gone.bindAddr(Port(0), "127.0.0.1")
    let port = gone.getLocalAddr()[1].int
    gone.close()
    var cfg = initNaviConfig()
    cfg.retry.limit = 0
    let api = newNavi(cfg)
    let why = api.whyNot("http://127.0.0.1:" & $port & "/")
    checkpoint why
    check "refused" in why.toLowerAscii
    sync api.close()

  when defined(posix):
    test "its socket should be closed with the wait for it (#509)":
      # On asyncdispatch it stayed open until the system gave up, after minutes.
      let peer = silent()
      var cfg = initNaviConfig()
      cfg.retry.limit = 0
      cfg.timeouts.connect = 30
      let api = newNavi(cfg)
      let url = "http://127.0.0.1:" & $peer.port & "/"
      check "timed out" in api.whyNot(url)
      let before = openFds()
      for _ in 1 .. 5: check "timed out" in api.whyNot(url)
      when declared(givenUpLater):
        api.config.timeouts.connect = 0
        for how in ["total", "attempt", "token"]:
          api.config.timeouts.total = if how == "total": 30 else: 0
          api.config.timeouts.attempt = if how == "attempt": 30 else: 0
          let token = newCancelToken()
          if how == "token": givenUpLater(token)
          check api.whyNot(url, token).len > 0
        let request = api.get(url)
        check openFds() > before
        sync api.close()
        var closed = false
        try: discard sync request
        except ClientClosedError: closed = true
        check closed
      check openFds() <= before
      peer.close()
