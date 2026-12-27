## An HTTP/2 origin (TLS, ALPN h2) that misbehaves between and during requests, for the
## tests of what the sync client does with a pooled h2 connection. One blocking thread per
## connection. Every answer is "<connection number> <path> <answers to our PINGs and
## SETTINGS so far>". The path says what else happens:
##
##   /ok          nothing
##   /bye         after the answer, the end of the connection
##   /cut         the same without a close_notify
##   /goaway      after the answer, a GOAWAY; the connection stays open but answers no more
##   /broken      after the answer, a frame that breaks the protocol; as /goaway
##   /news        50 ms after the answer, a SETTINGS and a PING
##   /shut        the same, with a SETTINGS that allows no stream at all
##   /half        after the answer, the first half of a PING; the rest comes 50 ms later
##   /pings       after the answer, PING answers that nobody asked for, without end; nothing is read
##   /die/ID      the end of the connection instead of an answer, the first time
##   /never       the end of the connection instead of an answer, every time
##   /begun       the end of the connection behind the head of the answer
##   /refuse/ID   RST_STREAM(REFUSED_STREAM), the first time
##   /reset       RST_STREAM(CANCEL)
##   /short       an answer with less body than its content-length says
##   /silent      no answer
##   /slow        an answer after 600 ms
##   /two/ID      answered twice per connection; then a GOAWAY leaves out the rest
import std/[atomics, nativesockets, net, openssl, os, strutils]
import navi/proto/h2/[frame, hpack]
import ./support_port
when defined(posix): from std/posix import signal, SIGPIPE, SIG_IGN
else: from std/winlean import accept

type Conn = tuple[fd: SocketHandle, number: int]

var
  number: Atomic[int]
  requests*: Atomic[int]                 ## request heads that have arrived
  following: Atomic[int]                 ## what follows an answer and is not sent yet
  seen: array[4096, Atomic[int]]         ## times that a path with this ID was asked for

proc settled*(): bool = following.load == 0

proc pickH2(ssl: SslPtr; output: ptr cstring; outlen: cstring; input: cstring;
            inlen: cuint; arg: pointer): cint {.cdecl.} =
  output[] = cstring("h2")
  cast[ptr char](outlen)[] = '\2'
  cint(SSL_TLSEXT_ERR_OK)

proc put(c: Socket, data: string) = c.send(data, {})     # see support_idle.nim

proc serve(c: Socket, arg: Conn) =
  var
    dec: FrameDecoder
    hdec = initHpackDecoder()
    raw = ""
    prefaced, deaf = false
    acks, twos = 0
  c.put(encodeSettings([]))
  while true:
    var buf = newString(16 * 1024)
    let n = c.recv(addr buf[0], buf.len)
    if n <= 0: return
    buf.setLen(n)
    raw.add buf
    if not prefaced:
      if raw.len < connectionPreface.len: continue
      raw = raw[connectionPreface.len .. ^1]
      prefaced = true
    dec.feed(raw)
    raw.setLen(0)
    var f: Frame
    while dec.next(f):
      let sid = f.streamId
      if f.typ in [ftPing.uint8, ftSettings.uint8]:
        if (f.flags and flagAck) != 0: inc acks
        elif f.typ == ftSettings.uint8: c.put(encodeSettingsAck())
        continue
      if f.typ != ftHeaders.uint8: continue
      var path = ""
      for (k, v) in hdec.decode(f.payload): (if k == ":path": path = v)
      requests.atomicInc
      if deaf: continue
      let parts = path.split('/')
      let first = parts.len < 3 or seen[parseInt(parts[2])].fetchAdd(1) == 0
      proc bye() = discard SSL_shutdown(c.sslHandle)
      proc answer(length = -1) =
        let body = $arg.number & " " & path & " " & $acks
        let head = HpackEncoder().encode({":status": "200",
          "content-length": $(if length < 0: body.len else: length)})
        c.put(encodeHeaders(sid, head, endStream = false, endHeaders = true) &
              encodeData(sid, body, true))
      case parts[1]
      of "die":
        if first:
          bye()
          return
        answer()
      of "never":
        bye()
        return
      of "begun":
        c.put(encodeHeaders(sid, HpackEncoder().encode({":status": "200"}), false, true))
        bye()
        return
      of "refuse":
        if first: c.put(encodeRstStream(sid, errRefusedStream)) else: answer()
      of "reset": c.put(encodeRstStream(sid, errCancel))
      of "short": answer(1000)
      of "slow":
        sleep(600)
        answer()
      of "silent": discard
      of "two":
        answer()
        inc twos
        if twos == 2:
          c.put(encodeGoAway(sid, errNoError))
          deaf = true
      else:
        following.atomicInc
        defer: following.atomicDec
        answer()
        case parts[1]
        of "bye":
          bye()
          return
        of "cut": return
        of "goaway":
          c.put(encodeGoAway(sid, errNoError))
          deaf = true
        of "broken":
          c.put(encodeData(0, "x", false))
          deaf = true
        of "news", "shut":
          sleep(50)
          let streams = if parts[1] == "shut": 0'u32 else: 7'u32
          c.put(encodeSettings({settingsMaxConcurrentStreams: streams}) &
                encodePing("12345678"))
        of "half":
          let ping = encodePing("12345678")
          c.put(ping[0 ..< 10])
          sleep(50)
          c.put(ping[10 .. ^1])
        of "pings":
          let some = repeat(encodePing("12345678", ack = true), 900)
          following.atomicDec            # nobody waits for the end of these
          defer: following.atomicInc
          while true: c.put(some)          # until the client has left
        else: discard

proc connection(arg: Conn) {.thread.} =
  {.cast(gcsafe).}:
    let c = newSocket(arg.fd, buffered = false)
    try:
      let dir = currentSourcePath.parentDir / "fixtures" / "tls"
      let ctx = newContext(verifyMode = CVerifyNone,
                           certFile = dir / "localhost.cert.pem",
                           keyFile = dir / "localhost.key.pem")
      discard SSL_CTX_set_alpn_select_cb(ctx.context, pickH2, nil)
      ctx.wrapConnectedSocket(c, handshakeAsServer)
      serve(c, arg)
    except CatchableError: discard
    arg.fd.hangUp()              # not `c.close`, which would say goodbye on /cut

proc accepting(listener: SocketHandle) {.thread.} =
  while true:
    let (fd, _) = accept(listener)
    if fd == osInvalidSocket: return
    createThread(create(Thread[Conn])[], connection, (fd, number.fetchAdd(1) + 1))

proc startH2Origin*(): string =
  ## Serve on a free port for the rest of the process. Returns the base URL.
  when defined(posix): signal(SIGPIPE, SIG_IGN)
  let l = newSocket(buffered = false)
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  createThread(create(Thread[SocketHandle])[], accepting, l.getFd())
  "https://127.0.0.1:" & $l.getLocalAddr()[1].int
