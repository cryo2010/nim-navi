## An origin over TLS, http/1.1 or h2 as the client offers, for passed_spec.nim: responses
## that another request follows, with bodies that go on in one way or another. It runs until
## the process ends, with a thread for each connection.
##
##   /<how>/302    a redirect to /ok
##   /<how>/401    a Digest challenge, or with an answer to one "fine"
##   /<how>/503    the first time, then "fine"; /<how>/503/late says "Retry-After: 60"
##   /<how>/303    a redirect to /ok as soon as the head of the request is in
##   /ok           "fine"
##
## where the body of the first answer is, by `how`:
##   hang     begun and never ended
##   flood    the same, with a megabyte (h2) or as much as the client takes (http/1.1)
##   long     hang, with a length of a gigabyte
##   small    "body", in a write of its own
##   slow     "body", 600 ms later
##   bomb     14 bytes that brotli expands to 4 MiB
##   broken   "body", which is no gzip as its Content-Encoding says
import std/[atomics, locks, net, openssl, os, strutils, tables]
from std/nativesockets import SocketHandle, accept, osInvalidSocket
import navi/proto/h2/[frame, hpack]
import ./support       # hexToBytes
import ./support_exit

var connections*, resets*: Atomic[int]    ## since they were last set
var seenLock: Lock
var seen: array[64, array[32, char]]      ## the paths that had a 503
var seenLen: int
initLock(seenLock)

proc firstTime(path: string): bool =
  {.cast(gcsafe).}:
    withLock seenLock:
      for i in 0 ..< seenLen:
        if $cast[cstring](addr seen[i]) == path: return
      doAssert path.len < 32 and seenLen < seen.len
      copyMem(addr seen[seenLen], path.cstring, path.len + 1)
      inc seenLen
      result = true

proc forget*() =
  ## Let each path be new again.
  withLock seenLock: seenLen = 0

type Answer = object
  status: int
  fields: seq[(string, string)]
  how: string             ## "" for a plain "fine"

proc answerTo(path, authorization: string): Answer =
  let parts = path.split('/')
  if parts.len < 3: return Answer(status: 200)
  let status = parseInt(parts[2])
  case status
  of 302, 303: result.fields = @[("location", "/ok")]
  of 401:
    if authorization.len > 0: return Answer(status: 200)
    result.fields = @[("www-authenticate", "Digest realm=\"r\", nonce=\"n\"")]
  else:
    if not firstTime(path): return Answer(status: 200)
    if parts.len > 3: result.fields = @[("retry-after", "60")]
  result.status = status
  result.how = parts[1]
  if result.how == "bomb": result.fields.add ("content-encoding", "br")
  if result.how == "broken": result.fields.add ("content-encoding", "gzip")

proc bodyOf(how: string): string =
  if how == "bomb": hexToBytes("9bffff3ff82700e2b14020f7fe07") else: "body"

proc pickAlpn(ssl: SslPtr; output: ptr cstring; outlen: cstring; input: cstring;
              inlen: cuint; arg: pointer): cint {.cdecl.} =
  var names {.global.} = "\x02h2\x08http/1.1"
  var offered = newString(inlen.int)
  copyMem(addr offered[0], input, inlen.int)
  let at = if "\x02h2" in offered: 0 else: 3
  output[] = cast[cstring](addr names[at + 1])
  cast[ptr char](outlen)[] = names[at]
  cint(SSL_TLSEXT_ERR_OK)

proc serveH1(c: Socket) =
  while true:
    var head = ""
    while not head.endsWith("\r\n\r\n"):
      let got = c.recv(1)
      if got.len == 0: return
      head.add got
    var authorization, coding = ""
    var length = 0
    for line in head.splitLines:
      let i = line.find(':')
      if i > 0:
        case line[0 ..< i].toLowerAscii
        of "authorization": authorization = line
        of "transfer-encoding": coding = line
        of "content-length": length = parseInt(line[i + 1 .. ^1].strip)
        else: discard
    let path = head.split(' ')[1]
    while length > 0:
      let got = c.recv(length)
      if got.len == 0: return
      length -= got.len
    let a = answerTo(path, authorization)
    var reply = "HTTP/1.1 " & $a.status & " X\r\n"
    for (k, v) in a.fields: reply.add k & ": " & v & "\r\n"
    case a.how
    of "": c.send(reply & "Content-Length: 4\r\n\r\nfine", {})
    of "small", "slow", "bomb", "broken":
      let body = bodyOf(a.how)
      c.send(reply & "Content-Length: " & $body.len & "\r\n\r\n", {})
      if a.how == "slow": sleep(600)
      c.send(body, {})
    of "long": c.send(reply & "Content-Length: 1000000000\r\n\r\nbo", {})
    else:
      c.send(reply & "Transfer-Encoding: chunked\r\n\r\n2\r\nbo\r\n", {})
      if a.how == "flood":
        let chunk = "4000\r\n" & repeat('x', 0x4000) & "\r\n"
        while true: c.send(chunk, {})          # until the client closes
    if a.how in ["hang", "long"] or coding.len > 0:
      while c.recv(4096).len > 0: discard
      return

proc serveH2(c: Socket) =
  c.send(encodeSettings([]), {})
  let enc = HpackEncoder()
  var dec = initHpackDecoder()
  var frames: FrameDecoder
  var preface = connectionPreface.len
  var asked: Table[uint32, (string, string)]
  while true:
    let data = c.recv(16384)
    if data.len == 0: return
    let skip = min(preface, data.len)
    preface -= skip
    frames.feed(data[skip .. ^1])
    var f: Frame
    while frames.next(f):
      let sid = f.streamId
      if f.typ == uint8(ftSettings) and (f.flags and flagAck) == 0:
        c.send(encodeSettingsAck(), {})
      elif f.typ == uint8(ftRstStream): resets.atomicInc
      elif f.typ == uint8(ftHeaders):
        var path, authorization = ""
        for (k, v) in dec.decode(f.payload):
          if k == ":path": path = v
          if k == "authorization": authorization = v
        asked[sid] = (path, authorization)
      if sid notin asked or ((f.flags and flagEndStream) == 0 and
                             not asked[sid][0].endsWith("/303")): continue
      let a = answerTo(asked[sid][0], asked[sid][1])
      asked.del sid
      proc body(s: string, last: bool) = c.send(encodeData(sid, s, endStream = last), {})
      var fields = @[(":status", $a.status)] & a.fields
      if a.how == "long": fields.add ("content-length", "1000000000")
      c.send(encodeHeaders(sid, enc.encode(fields), endStream = false, endHeaders = true), {})
      case a.how
      of "": body("fine", true)
      of "small", "bomb", "broken": body(bodyOf(a.how), true)
      of "slow":
        sleep(600)
        body("body", true)
      of "flood":
        for i in 0 ..< 64: body(repeat('x', 0x4000), false)
      else: body("bo", false)

proc serve(fd: SocketHandle) {.thread.} =
  {.cast(gcsafe).}:
    let c = newSocket(fd, buffered = false)
    try:
      let dir = currentSourcePath.parentDir / "fixtures" / "tls"
      let ctx = newContext(verifyMode = CVerifyNone,
                           certFile = dir / "localhost.cert.pem",
                           keyFile = dir / "localhost.key.pem")
      discard SSL_CTX_set_alpn_select_cb(ctx.context, pickAlpn, nil)
      ctx.wrapConnectedSocket(c, handshakeAsServer)
      var name: cstring
      var len: cuint
      SSL_get0_alpn_selected(c.sslHandle, addr name, addr len)
      if len == 2: serveH2(c) else: serveH1(c)
    except CatchableError: discard
    try: c.close()
    except CatchableError: discard

proc accepting(l: SocketHandle) {.thread.} =
  while true:
    let (fd, _) = accept(l)
    if fd == osInvalidSocket: return
    connections.atomicInc
    startServing(serve, fd)

proc startPassing*(): string =
  ## Returns the base URL.
  let l = newSocket(buffered = false)
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  result = "https://127.0.0.1:" & $l.getLocalAddr()[1].int
  createThread(create(Thread[SocketHandle])[], accepting, l.getFd())
