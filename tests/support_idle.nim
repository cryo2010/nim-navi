## An http/1.1 origin that misbehaves between requests, for the tests of what the client
## does with an idle connection. In cleartext or over TLS, one blocking thread per
## connection. Every answer is "<connection number> <path>", so a test sees both whether
## the connection was reused and whether the answer belongs to its request. The path says
## what follows the answer:
##
##   /ok       nothing
##   /twice    a second response, in the same write
##   /pair     a second response, in a write of its own right after the first
##   /late     a second response, 50 ms later
##   /byte     one byte, 50 ms later
##   /bye      the end of the connection
##   /cut      the end of the connection, over TLS without a close_notify
##   /first    nothing, but only the first request of a connection is answered: later ones
##             get the end of the connection
##   /drop     the same, over TLS without a close_notify
##   /interim  nothing, but the second request of a connection gets a 103 and its end
##   /head     the same, with the first bytes of a status line instead
##   /body     the same, with half of an answer
##   /stall    nothing, but the second request of a connection gets no answer
##   /garbage  nothing, but the second request of a connection gets a head that is no HTTP
##   /refuse   a 413 in two pieces, and what still comes counts as `refusedBytes`
##   /half     the end of the connection, in the middle of the answer
##   /endless  is a body without a length and without an end
##   /reset    is a body without a length, cut by a reset
##   /close    is the same body, ended as it should be
##   /reset-early, /end-early  the same two while the request body, which nobody reads, is
##             still on its way. The second is reset as well, but after its end
##   /huge     nothing, but the answer has a Content-Length of 1 TB and no body
##   /ticket   over TLS a new session ticket, 50 ms later
##
## A body whose request has an `Expect` is not read, and a HEAD is answered with the head and, wrongly and 50 ms later, the body.
import std/[atomics, nativesockets, net, os, strutils]
import ./support_port
when defined(ssl):
  import std/openssl
  proc SSL_new_session_ticket(ssl: SslPtr): cint
    {.cdecl, dynlib: DLLSSLName, importc.}         # OpenSSL 3.0
  proc SSL_do_handshake(ssl: SslPtr): cint {.cdecl, dynlib: DLLSSLName, importc.}
when defined(posix):
  from std/posix import signal, SIGPIPE, SIG_IGN, SOL_SOCKET, SO_LINGER, setsockopt, SockLen,
    shutdown, SHUT_WR
else:
  from std/winlean import accept, shutdown, SOL_SOCKET, setsockopt, SockLen
  const SO_LINGER = 0x80.cint

type
  Conn = tuple[fd: SocketHandle, tls: bool, number: int]
  Listener = tuple[fd: SocketHandle, tls, proxy: bool]

var
  live*: Atomic[int]               ## connections to the origin that are still open
  requests*: Atomic[int]           ## requests read so far
  refusedBytes*: Atomic[int]       ## of a body that the server had refused
  answering*: Atomic[int]          ## answers whose "what follows" is not all sent yet
  proxied*: Atomic[int]            ## connections through the proxy that are still open
  proxyIdle*: Atomic[int]          ## looks in a row at which the proxy had nothing to do
  inAnswer {.threadvar.}: bool
  resets {.threadvar.}: bool

proc answers(on: bool) =
  if on != inAnswer: discard answering.fetchAdd(if on: 1 else: -1)
  inAnswer = on

proc response(body: string): string =
  "HTTP/1.1 200 OK\r\ncontent-length: " & $body.len & "\r\n\r\n" & body

proc reset(fd: SocketHandle) =
  var now = when defined(windows): [1.cushort, 0.cushort] else: [1.cint, 0.cint]
  doAssert setsockopt(fd, SOL_SOCKET, SO_LINGER, addr now, sizeof(now).SockLen) == 0
  fd.close()

proc serve(c: Socket, arg: Conn) =
  # `{}`: with the default SafeDisconn, a send to a client that left is tried forever.
  var served = 0
  while true:
    answers false
    var head = ""
    while not head.endsWith("\r\n\r\n"):
      let b = c.recv(1)
      if b.len == 0: return
      head.add b
    let path = head.split(' ')[1]
    discard requests.fetchAdd(1)
    if path in ["/reset-early", "/end-early"]:
      c.send("HTTP/1.1 200 OK\r\n\r\nsome", {})
      if path == "/end-early":
        discard shutdown(arg.fd, (when defined(windows): 1 else: SHUT_WR))
      sleep(100)
      resets = true
      return
    let expects = "expect: " in head.toLowerAscii
    if path == "/refuse":
      # Early and in two pieces; then what the client sends although it is refused.
      c.send("HTTP/1.1 413 Content Too Large\r\ncontent-length: 2\r\n", {})
      sleep(100)
      c.send("\r\nno", {})
      while (let more = c.recv(1); more.len > 0): discard refusedBytes.fetchAdd(1)
      return
    if not expects and "content-length: " in head.toLowerAscii:    # one digit is all the tests send
      discard c.recv(parseInt($head.toLowerAscii.split("content-length: ")[1][0]))
    answers true
    let answer = response($arg.number & " " & path)
    inc served
    if path == "/huge":
      c.send("HTTP/1.1 200 OK\r\ncontent-length: 1000000000000\r\n\r\n", {})
      discard c.recv(1)            # until the client has left
      return
    if path in ["/reset", "/close"]:
      c.send("HTTP/1.1 200 OK\r\n\r\nsome", {})
      if path == "/reset":
        sleep(50)                  # some systems drop what has not been read yet
        resets = true
      else:
        when defined(ssl):
          if arg.tls: discard SSL_shutdown(c.sslHandle)
      return
    if path == "/endless":
      c.send("HTTP/1.1 200 OK\r\n\r\n", {})
      while true: c.send('x'.repeat(16_000), {})
    if served > 1 and path == "/garbage":
      c.send("HTTP/1.1 200 OK\r\nno colon\r\n\r\n", {})
      discard c.recv(1)
      return
    if served > 1 and path == "/stall":
      discard c.recv(1)            # until the client has left
      return
    if served > 1 or path == "/half":
      case path
      of "/interim": c.send("HTTP/1.1 103 Early Hints\r\n\r\n", {})
      of "/head": c.send(answer[0 .. 9], {})
      of "/half", "/body": c.send(answer[0 .. ^2], {})
      else: discard
    if path == "/half" or
       (served > 1 and path in ["/first", "/drop", "/interim", "/head", "/body"]):
      when defined(ssl):
        if arg.tls and path != "/drop": discard SSL_shutdown(c.sslHandle)
      return
    if head.startsWith("HEAD"):
      let stop = answer.find("\r\n\r\n") + 4
      c.send(answer[0 ..< stop], {})
      sleep(50)
      c.send(answer[stop .. ^1], {})
      continue
    c.send(if path == "/twice": answer & response("stray") else: answer, {})
    if path in ["/late", "/byte", "/ticket"]: sleep(50)
    case path
    of "/pair": c.send(response("stray"), {})
    of "/late": c.send(response("stray"), {})
    of "/byte": c.send("H", {})
    of "/bye":
      when defined(ssl):
        if arg.tls: discard SSL_shutdown(c.sslHandle)
      return
    of "/cut": return
    of "/ticket":
      when defined(ssl):
        if arg.tls:
          doAssert SSL_new_session_ticket(c.sslHandle) == 1
          doAssert SSL_do_handshake(c.sslHandle) == 1     # sends it
    else: discard

proc connection(arg: Conn) {.thread.} =
  {.cast(gcsafe).}:
    discard live.fetchAdd(1)
    let c = newSocket(arg.fd, buffered = false)
    try:
      when defined(ssl):
        if arg.tls:
          let dir = currentSourcePath.parentDir / "fixtures" / "tls"
          let ctx = newContext(verifyMode = CVerifyNone,
                               certFile = dir / "localhost.cert.pem",
                               keyFile = dir / "localhost.key.pem")
          ctx.wrapConnectedSocket(c, handshakeAsServer)
      serve(c, arg)
    except CatchableError: discard
    if resets: arg.fd.reset()
    else: arg.fd.hangUp()        # not `c.close`, which would say goodbye on /cut
    answers false
    discard live.fetchAdd(-1)

when defined(ssl):
  proc wrapServer(fd: SocketHandle): Socket =
    result = newSocket(fd, buffered = false)
    let dir = currentSourcePath.parentDir / "fixtures" / "tls"
    let ctx = newContext(verifyMode = CVerifyNone, certFile = dir / "localhost.cert.pem",
                         keyFile = dir / "localhost.key.pem")
    ctx.wrapConnectedSocket(result, handshakeAsServer)

  proc relay(arg: Conn) {.thread.} =
    ## One connection of an https:// proxy. What the origin sends is collected for a
    ## moment, so that several TLS records of its session travel in one of the proxy's.
    {.cast(gcsafe).}:
      let up = newSocket(buffered = false)
      discard proxied.fetchAdd(1)
      try:
        let c = wrapServer(arg.fd)
        var head = ""
        while not head.endsWith("\r\n\r\n"):
          let b = c.recv(1)
          if b.len == 0: return
          head.add b
        doAssert head.startsWith("CONNECT ")
        up.connect("127.0.0.1", Port(parseInt(head.split(' ')[1].split(':')[1])))
        c.send("HTTP/1.1 200 OK\r\n\r\n", {})
        var buf = newString(16_000)              # what fits into one record
        while true:
          var fds = @[arg.fd, up.getFd]
          let ready = selectRead(fds, 10)
          if ready < 0: break
          if ready == 0:
            discard proxyIdle.fetchAdd(1)
            continue
          proxyIdle.store(0)
          if up.getFd in fds:        # first: the origin may be gone when we write to it
            sleep(20)
            let n = nativesockets.recv(up.getFd, addr buf[0], buf.len.cint, 0)
            if n <= 0: break
            c.send(buf[0 ..< n], {})
            proxyIdle.store(0)
          if arg.fd in fds or SSL_pending(c.sslHandle) > 0:
            let n = SSL_read(c.sslHandle, addr buf[0], buf.len)
            if n <= 0: break
            up.send(buf[0 ..< n], {})
      except CatchableError: discard
      finally:
        discard proxied.fetchAdd(-1)
        up.close()
        arg.fd.hangUp()

proc accepting(arg: Listener) {.thread.} =
  var number = 0
  while true:
    let (fd, _) = accept(arg.fd)
    if fd == osInvalidSocket: return
    inc number
    let serve = if not arg.proxy: connection else: (when defined(ssl): relay else: connection)
    createThread(create(Thread[Conn])[], serve, (fd, arg.tls, number))

proc startOrigin*(tls: bool, proxy = false): string =
  ## Serve on a free port for the rest of the process. Returns the base URL. With `proxy`
  ## it is an https:// proxy that is served, for CONNECT to origins on this machine.
  when defined(posix): signal(SIGPIPE, SIG_IGN)
  let l = newSocket(buffered = false)
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  createThread(create(Thread[Listener])[], accepting, (l.getFd(), tls, proxy))
  (if tls: "https" else: "http") & (if proxy: "://localhost:" else: "://127.0.0.1:") & $l.getLocalAddr()[1].int
