## An origin for the duplex `stream()` tests: it answers while the request body is still
## arriving, or refuses to read it, and records what became of each upload. Speaks
## http/1.1 in cleartext, and http/1.1 or h2 (by ALPN) over TLS. One blocking thread per
## connection, off the client's event loop. `tests/interop/http3/duplex_server.py` is its
## HTTP/3 twin and implements the same routes.
##
## The first path segment picks the behaviour and the second names the upload, for
## `/outcome` and `/release` to refer to:
##
##   /echo/ID     200 at once, then every body chunk back as it arrives. The end of the
##                body ends the response, with the request trailers echoed back as
##                trailers under an `x-echo-` prefix.
##   /raw/ID      (h1) the same, but delimited by the end of the connection.
##   /sink/ID     200 with the body length, once the whole body is in.
##   /auth/ID     (h1) like /sink, answering with the Proxy-Authorization field. The server
##                stands in for a proxy then, which is asked for an absolute URL.
##   /early/ID    a complete 200 ("early") at once. The body is read but not needed.
##   /burst/ID    the numbers from 0 to 99 at once, each in a write of its own (h2: with a
##                PING before it, which wants an answer). The body is not read.
##   /trailed/ID  a complete 200 ("body") at once, with the trailer `x-sum: 7`.
##   /slam/ID     (h1) a complete 413 at once, then the connection is closed unread.
##   /stall/ID    200 and "hi" at once; the body is not read (h2: gets no window) until
##                `/release/ID`, and then treated like /echo.
##   /slow/ID     (h1) like /sink, reading 5 MB/s for two seconds, then all the rest.
##                Its receive buffer is small: one that took the whole body at once
##                would leave the client waiting for a server that shows no progress.
##   /chatty/ID   one 103 after another, and the body is not read.
##   /cut/ID      (h1) a complete 413 at once, then the connection is closed for good:
##                more of the body is answered with a reset.
##   /refuse/ID   a 103, then a complete 413 ("no") at once. The body is not read (h2: gets
##                no window), and the connection stays open, until `/release/ID`.
##   /half/ID     the head of a 413 and half of its body, then the end of the connection.
##   /lazy/ID     (h1) "early" at once, then like /sink at some 7 MB/s.
##   /hold/ID     nothing: the body is read, and never answered.
##   /hangup/ID   the connection is closed once the first body bytes are in.
##   /last/ID     (h1) like /early, then the connection is closed as the head of the next
##                request arrives, without an answer.
##   /wedge/ID    (h2) 200 and "hi" at once and all the window there is, but nothing more
##                is read from the connection until `/release/ID`, which ends it.
##   /flood/N/ID  (h2) 200 and N bytes, as fast as the client's windows allow. `/outcome`
##                counts them as body bytes.
##   /pings/ID    (h2) 200, then PING frames, reading nothing more.
##   /drop/ID     the connection is closed at once, with no answer.
##   /expect/ID   (h1) a 417 without reading the body.
##   /to/STATUS/ROUTE/ID   STATUS and `location: /ROUTE/ID` once the first body bytes are
##                in; like /early.
##   /hop/STATUS/ROUTE/ID  the same, without waiting for any of the body.
##   /outcome/ID  "<attempts> <pending|complete|aborted> <body bytes> <trailers>"
##   /release/ID
import std/[atomics, net, os, strutils, tables, times, locks]
from std/nativesockets import SocketHandle, accept, osInvalidSocket, selectRead,
  setSockOptInt, SOL_SOCKET
when defined(ssl): import std/openssl
when defined(posix): from std/posix import shutdown, SO_RCVBUF
else:
  from std/winlean import shutdown
  const SO_RCVBUF = 0x1002           # winlean lacks it
import navi/proto/h2/frame
import navi/proto/h2/hpack
import ./support_exit

type
  Upload = object
    attempts, bytes: int
    burst: int             ## the client's port, once /burst has sent everything
    state, trailers: string
    released: bool
  Origin* = object
    port*: int
    tls: bool

# The threads run until the process ends, so what they share is allocated by hand: a
# global would be destroyed under them on the way out.
let
  table = create(Table[string, Upload])
  lock = create(Lock)
initLock(lock[])

template upload(id: string, body: untyped) =
  ## Run `body` with `u` bound to the record of upload `id`.
  {.cast(gcsafe).}:
    withLock lock[]:
      var u {.inject.} = table[].getOrDefault(id)
      body
      table[][id] = u

var pulledAt* = 0.0    ## when a `blobs` body was last asked for a chunk

type Attempt = tuple[id: string, n: int]
  ## One request for an upload. After a redirect or a retry the thread of the one before may
  ## still have something to report, which must not count for the new one.

proc begin(id: string): Attempt =
  upload(id):
    (inc u.attempts; u.state = "pending"; u.bytes = 0; u.trailers = "")
    result = (id, u.attempts)
proc took(a: Attempt, n: int) =
  upload(a.id):
    if u.attempts == a.n: u.bytes += n
proc finish(a: Attempt, state: string, trailers = "") =
  if a.n == 0: return
  upload(a.id):
    if u.attempts == a.n and u.state == "pending": (u.state = state; u.trailers = trailers)
proc burst(a: Attempt, c: Socket) =
  upload(a.id): u.burst = c.getPeerAddr()[1].int
proc burstPort*(id: string): int =
  upload(id): result = u.burst
proc isReleased(id: string): bool =
  upload(id): result = u.released
proc control(route, id: string): string =
  ## The answer to `/outcome` and `/release`.
  upload(id):
    if route == "release": u.released = true
    result = $u.attempts & " " & u.state & " " & $u.bytes & " " & u.trailers

proc fields(trailers: seq[(string, string)]): string =
  for (k, v) in trailers: result.add k & "=" & v & ";"

proc more(c: Socket, waitMs: int): tuple[ready: bool, data: string] =
  ## One read, waiting at most `waitMs`; `ready` with "" is the end of the connection.
  var fds = @[c.getFd()]
  if not c.hasDataBuffered and selectRead(fds, waitMs) <= 0: return
  result.ready = true
  try:
    result.data = newString(16 * 1024)
    result.data.setLen(max(0, c.recv(addr result.data[0], result.data.len)))
  except CatchableError: result.data = ""

proc put(c: Socket, data: string) =
  ## Write all of `data`, raising when the client is gone: with its default flags std/net
  ## retries a TLS write to a closed connection for ever.
  c.send(data, flags = {})

# --- http/1.1 ------------------------------------------------------------------

type H1Body = object
  ## Incremental request body reader.
  chunked, done: bool
  left: int            ## content-length bytes to come
  buf: string
  trailers: seq[(string, string)]

proc parseTrailers(b: var H1Body): bool =
  ## After the last chunk: trailer lines up to an empty one.
  let stop = if b.buf.startsWith("\r\n"): 0 else: b.buf.find("\r\n\r\n")
  if stop < 0: return false
  for line in b.buf[0 ..< stop].splitLines:
    let colon = line.find(':')
    if colon > 0: b.trailers.add (line[0 ..< colon].toLowerAscii, line[colon + 1 .. ^1].strip)
  b.buf = b.buf[stop + (if stop == 0: 2 else: 4) .. ^1]
  b.done = true
  true

proc take(b: var H1Body): string =
  ## The body bytes decodable from what has arrived.
  if not b.chunked:
    result = b.buf[0 ..< min(b.left, b.buf.len)]
    b.buf = b.buf[result.len .. ^1]
    b.left -= result.len
    b.done = b.left == 0
    return
  while not b.done:
    let eol = b.buf.find("\r\n")
    if eol < 0: return
    let size = parseHexInt(b.buf[0 ..< eol])
    if size == 0:
      let saved = b.buf
      b.buf = b.buf[eol + 2 .. ^1]
      if not b.parseTrailers(): b.buf = saved
      return
    if b.buf.len < eol + 2 + size + 2: return
    # (`substr` copies in bulk. A slice goes byte by byte, which takes over a second for
    # a large chunk under a sanitizer, and the client waits.)
    result.add b.buf.substr(eol + 2, eol + 1 + size)
    b.buf = b.buf.substr(eol + 2 + size + 2)

proc respond(c: Socket, status, body: string, extra = "") =
  c.put("HTTP/1.1 " & status & "\r\ncontent-length: " & $body.len & "\r\n" & extra &
         "\r\n" & body)

proc redirect(c: Socket, parts: seq[string]) =
  c.respond(parts[2] & " Moved", "", "location: /" & parts[3] & "/" & parts[^1] & "\r\n")

proc serveH1(c: Socket, first: string) =
  var buf = first
  var current: Attempt                          # the upload being served
  defer:
    finish(current, "aborted")                  # a no-op once it is complete
  while true:                                   # one request per turn
    while "\r\n\r\n" notin buf:
      let got = c.more(20_000)
      if got.data.len == 0: return
      buf.add got.data
    let stop = buf.find("\r\n\r\n")
    let lines = buf[0 ..< stop].split("\r\n")
    var path = lines[0].split(' ')[1]
    if path.startsWith("http://"): path = path[path.find('/', "http://".len) .. ^1]
    let parts = path.split('/')
    let route = parts[1]
    let id = parts[^1]
    var body = H1Body(buf: buf[stop + 4 .. ^1])
    var login = ""
    for l in lines[1 .. ^1]:
      let low = l.toLowerAscii
      if low.startsWith("content-length:"): body.left = parseInt(l[15 .. ^1].strip)
      if low.startsWith("proxy-authorization:"): login = l["proxy-authorization:".len .. ^1].strip
      if low.startsWith("transfer-encoding:"): body.chunked = "chunked" in low
    if route in ["outcome", "release"]:
      c.respond("200 OK", control(route, id))
      buf = body.buf
      continue
    current = begin(id)
    let began = epochTime()
    case route
    of "echo", "stall":
      c.put("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-echo\r\n\r\n")
      if route == "stall":
        c.put("2\r\nhi\r\n")
        var waited = 0
        while not isReleased(id) and waited < 20_000: (sleep(10); waited += 10)
    of "raw": c.put("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
    of "early": c.respond("200 OK", "early")
    of "lazy": c.respond("200 OK", "early")
    of "burst":
      c.put("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
      for i in 0 ..< 100: c.put(toHex(($i).len + 1) & "\r\n" & $i & ",\r\n")
      c.put("0\r\n\r\n")
      current.burst(c)
      while c.more(20_000).data.len > 0: discard
      return
    of "cut":
      c.respond("413 Content Too Large", "cut", "connection: close\r\n")
      raise newException(IOError, "cut")
    of "chatty":
      setSockOptInt(c.getFd, SOL_SOCKET.int, int(SO_RCVBUF), 128 * 1024)
      while true:                                 # until the client is gone, which raises
        c.put("HTTP/1.1 103 Early Hints\r\nlink: </x>\r\n\r\n")
        sleep(1)
    of "refuse":
      c.put("HTTP/1.1 103 Early Hints\r\nlink: </x>\r\n\r\n")
      c.respond("413 Content Too Large", "no")
      var waited = 0
      while not isReleased(id) and waited < 20_000: (sleep(10); waited += 10)
      return
    of "half":
      c.put("HTTP/1.1 413 Content Too Large\r\ncontent-length: 4\r\n\r\nno")
      return
    of "last":
      c.respond("200 OK", "last")
      buf = body.buf
      while "\r\n\r\n" notin buf:
        let got = c.more(20_000)
        if got.data.len == 0: break
        buf.add got.data
      return
    of "trailed":
      c.put("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" &
            "4\r\nbody\r\n0\r\nx-sum: 7\r\n\r\n")
    of "hop": c.redirect(parts)
    of "slam":
      c.respond("413 Content Too Large", "slam", "connection: close\r\n")
      return
    of "drop": return
    of "slow": setSockOptInt(c.getFd, SOL_SOCKET.int, int(SO_RCVBUF), 128 * 1024)
    of "expect":
      c.respond("417 Expectation Failed", "no")
      return
    else: discard
    var redirected = false
    while true:                                 # the body
      let data = body.take()
      if data.len > 0:
        if route == "to" and not redirected:
          redirected = true
          c.redirect(parts)
        took(current, data.len)
        if route == "hangup": return
        if route in ["echo", "stall"]: c.put(toHex(data.len) & "\r\n" & data & "\r\n")
        elif route == "raw": c.put(data)
      if body.done: break
      let got = c.more(20_000)
      if got.data.len == 0:
        return
      body.buf.add got.data
      if route == "lazy": sleep(2)
      if route == "slow":          # by the clock: a sleep takes far longer on a busy machine
        while epochTime() - began < min(2.0, body.buf.len / 5_000_000): sleep(2)
    finish(current, "complete", fields(body.trailers))
    case route
    of "echo", "stall":
      var tail = "0\r\n"
      for (k, v) in body.trailers: tail.add "x-echo-" & k & ": " & v & "\r\n"
      c.put(tail & "\r\n")
    of "raw": return
    of "hold":
      while c.more(20_000).data.len > 0: discard
      return
    of "sink", "slow":
      upload(id): c.respond("200 OK", $u.bytes)
    of "auth": c.respond("200 OK", login)
    else: discard
    buf = body.buf

# --- h2 ------------------------------------------------------------------------

type H2Side = object
  ## One request stream, server side.
  route, id: string
  attempt: Attempt
  reply: string            ## body bytes waiting for the client's window, from `at`
  at: int
  window: int              ## the client's stream window
  owed: int                ## request bytes a stalled stream has not granted back
  trailers: seq[(string, string)]
  parts: seq[string]       ## the path of a redirect still to be answered
  ended: bool              ## the request ended
  finishing: bool          ## end the response once `reply` is out
  closed: bool             ## END_STREAM sent

proc block4(fields: seq[(string, string)]): string =
  HpackEncoder().encode(fields)

proc serveH2(c: Socket, first: string) =
  var
    dec: FrameDecoder
    hdec = initHpackDecoder()
    streams: OrderedTable[uint32, H2Side]
    connWindow = 65_535
    initial = 65_535
    raw = first
    prefaced = false
  c.put(encodeSettings([]))
  template answer(sid: uint32, status: string, extra: seq[(string, string)] = @[]) =
    c.put(encodeHeaders(sid, block4(@[(":status", status)] & extra),
                         endStream = false, endHeaders = true))
  template redirect(sid: uint32, s: var H2Side, parts: seq[string]) =
    answer(sid, parts[2], @[("location", "/" & parts[3] & "/" & s.id)])
    s.finishing = true
  proc push(sid: uint32, s: var H2Side) =
    ## Send what the client's windows allow, then the end of the response.
    while s.at < s.reply.len and not s.closed:
      let n = min(min(s.reply.len - s.at, 16_384), min(s.window, connWindow))
      if n <= 0: return
      c.put(encodeData(sid, s.reply[s.at ..< s.at + n], false))
      if s.route == "flood": took(s.attempt, n)
      s.at += n
      s.window -= n
      connWindow -= n
    s.reply.setLen(0)
    s.at = 0
    if s.finishing and not s.closed and (s.route != "stall" or isReleased(s.id)):
      s.closed = true
      var tail: seq[(string, string)]
      if s.route in ["echo", "stall"]:
        for (k, v) in s.trailers: tail.add ("x-echo-" & k, v)
      elif s.route == "trailed": tail.add ("x-sum", "7")
      if tail.len > 0: c.put(encodeHeaders(sid, block4(tail), true, true))
      else: c.put(encodeData(sid, "", true))
  proc requestEnded(s: var H2Side) =
    s.ended = true
    finish(s.attempt, "complete", fields(s.trailers))
    if s.route == "sink":
      upload(s.id): s.reply.add $u.bytes
    s.finishing = s.route != "hold"
  try:
    while true:
      let got = c.more(20)
      if got.ready and got.data.len == 0: break
      raw.add got.data
      if not prefaced:
        if raw.len < connectionPreface.len: continue
        raw = raw[connectionPreface.len .. ^1]
        prefaced = true
      dec.feed(raw)
      raw.setLen(0)
      var f: Frame
      while dec.next(f):
        let sid = f.streamId
        if f.typ > ftContinuation.uint8: continue
        case FrameType(f.typ)
        of ftSettings:
          if (f.flags and flagAck) == 0:
            for (k, v) in parseSettings(f.payload):
              if k == settingsInitialWindowSize: initial = v.int
            c.put(encodeSettingsAck())
        of ftPing:
          if (f.flags and flagAck) == 0: c.put(encodePing(f.payload, ack = true))
        of ftWindowUpdate:
          let n = readU32(f.payload, 0).int
          if sid == 0: connWindow += n
          elif sid in streams: streams[sid].window += n
        of ftRstStream:
          if sid in streams:
            finish(streams[sid].attempt, "aborted")
            streams.del(sid)
        of ftHeaders:
          let hs = hdec.decode(f.payload)
          if sid in streams:                    # request trailers
            streams[sid].trailers = hs
          else:
            var path = ""
            for (k, v) in hs: (if k == ":path": path = v)
            let parts = path.split('/')
            var s = H2Side(route: parts[1], id: parts[^1], window: initial)
            if s.route in ["outcome", "release"]:
              s.reply = control(s.route, s.id)
              s.finishing = true
              answer(sid, "200")
            else:
              s.attempt = begin(s.id)
              streams[sid] = s                  # on record, should an answer fail
              case s.route
              of "early": (answer(sid, "200"); s.reply = "early"; s.finishing = true)
              of "trailed": (answer(sid, "200"); s.reply = "body"; s.finishing = true)
              of "refuse":
                c.put(encodeHeaders(sid, block4(@[(":status", "103"), ("link", "</x>")]),
                                    endStream = false, endHeaders = true))
                answer(sid, "413")
                s.reply = "no"
                s.finishing = true
              of "burst":
                answer(sid, "200")
                for i in 0 ..< 100:
                  c.put(encodePing("12345678"))
                  c.put(encodeData(sid, $i & ",", endStream = i == 99))
                s.attempt.burst(c)
                while c.more(20_000).data.len > 0: discard
                return
              of "chatty":
                setSockOptInt(c.getFd, SOL_SOCKET.int, int(SO_RCVBUF), 128 * 1024)
                c.put(encodeWindowUpdate(0, 1 shl 30) & encodeWindowUpdate(sid, 1 shl 30))
                while true:                      # until the client is gone, which raises
                  answer(sid, "103", @[("link", "</x>")])
                  sleep(1)
              of "half":
                answer(sid, "413", @[("content-length", "4")])
                c.put(encodeData(sid, "no", false))
                return
              of "to": s.parts = parts
              of "hop": redirect(sid, s, parts)
              of "stall": (answer(sid, "200"); s.reply = "hi")
              of "flood":
                answer(sid, "200")
                s.reply = repeat('x', parseInt(parts[2]))
                s.finishing = true
              of "wedge":
                c.put(encodeWindowUpdate(0, 1 shl 30) & encodeWindowUpdate(sid, 1 shl 30))
                answer(sid, "200")
                c.put(encodeData(sid, "hi", false))
                var waited = 0
                while not isReleased(s.id) and waited < 20_000: (sleep(10); waited += 10)
                return
              of "pings":
                answer(sid, "200")
                let pings = repeat(encodePing("12345678"), 1000)
                for _ in 0 ..< 4_000: c.put(pings)
                return
              of "drop": return
              of "hangup", "hold": discard
              else: answer(sid, "200")
            streams[sid] = s
          if (f.flags and flagEndStream) != 0 and streams[sid].route notin
             ["outcome", "release"]: requestEnded(streams[sid])
        of ftData:
          if sid in streams:
            let n = f.payload.len
            took(streams[sid].attempt, n)
            if streams[sid].route == "hangup" and n > 0: return
            if streams[sid].parts.len > 0 and n > 0:
              redirect(sid, streams[sid], streams[sid].parts)
              streams[sid].parts.setLen(0)
            if n > 0:
              c.put(encodeWindowUpdate(0, n.uint32))
              if streams[sid].route == "stall" and not isReleased(streams[sid].id):
                streams[sid].owed += n
              elif streams[sid].route != "refuse":
                c.put(encodeWindowUpdate(sid, n.uint32))
            if streams[sid].route in ["echo", "stall"]: streams[sid].reply.add f.payload
            if (f.flags and flagEndStream) != 0: requestEnded(streams[sid])
        else: discard
      for sid, s in streams.mpairs:
        if s.owed > 0 and isReleased(s.id):
          c.put(encodeWindowUpdate(sid, s.owed.uint32))
          s.owed = 0
        if s.route != "stall" or isReleased(s.id) or s.reply == "hi": push(sid, s)
  finally:
    for s in streams.values: finish(s.attempt, "aborted")

# --- listeners -------------------------------------------------------------------

when defined(ssl):
  proc pickAlpn(ssl: SslPtr; output: ptr cstring; outlen: cstring; input: cstring;
                inlen: cuint; arg: pointer): cint {.cdecl.} =
    ## Take h2 when it is offered, else the first protocol.
    var i = 0
    var at = 0
    while i < inlen.int:
      if input[i].int == 2 and input[i + 1] == 'h' and input[i + 2] == '2': at = i
      i += input[i].int + 1
    output[] = cast[cstring](unsafeAddr input[at + 1])
    cast[ptr char](outlen)[] = input[at]
    cint(SSL_TLSEXT_ERR_OK)

# Threads are handed descriptors, never a `Socket`: it is a ref, and its count and cycle
# bookkeeping belong to the thread that made it.
type Descriptor = tuple[fd: SocketHandle, tls: bool]

proc connection(arg: Descriptor) {.thread.} =
  {.cast(gcsafe).}:
    let c = newSocket(arg.fd, buffered = false)
    var abrupt = false
    try:
      when defined(ssl):
        if arg.tls:
          let dir = currentSourcePath.parentDir / "fixtures" / "tls"
          let ctx = newContext(verifyMode = CVerifyNone,
                               certFile = dir / "localhost.cert.pem",
                               keyFile = dir / "localhost.key.pem")
          discard SSL_CTX_set_alpn_select_cb(ctx.context, pickAlpn, nil)
          ctx.wrapConnectedSocket(c, handshakeAsServer)
      let first = c.more(20_000).data
      if first.startsWith("PRI"): serveH2(c, first) else: serveH1(c, first)
    except CatchableError as e: abrupt = e.msg == "cut"
    # What the client has sent and nobody read would turn the close into a reset, which
    # may discard a response the client has not read yet.
    try:
      if not abrupt:
        when defined(ssl):
          if arg.tls: discard SSL_shutdown(c.sslHandle)      # says goodbye, reads on
        discard shutdown(c.getFd(), cint(1))
        while c.more(200).data.len > 0: discard
    except CatchableError: discard
    try: c.close()
    except CatchableError: discard

var accepted: Atomic[int]
proc connectionsMade*(): int = accepted.load
  ## How many connections the origins of this process have accepted so far.

proc accepting(arg: Descriptor) {.thread.} =
  while true:
    let (fd, _) = accept(arg.fd)
    if fd == osInvalidSocket: return
    accepted.atomicInc
    startServing(connection, (fd, arg.tls))

proc startOrigin*(tls: bool): Origin =
  ## Serve on a free port for the rest of the process.
  let l = newSocket(buffered = false)       # closed by the end of the process only
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  result = Origin(port: l.getLocalAddr()[1].int, tls: tls)
  createThread(create(Thread[Descriptor])[], accepting, (l.getFd(), tls))

proc url*(o: Origin, path: string): string =
  (if o.tls: "https" else: "http") & "://127.0.0.1:" & $o.port & path
