## An origin for streamed_spec.nim: it answers by path, the same over HTTP/1.1 (`http://`)
## and HTTP/2 (`https://`). What the path stands for is in `answerTo`. No leading 't', so
## the runner skips it.
import std/[atomics, net, openssl, os, strutils]
from std/nativesockets import SocketHandle
import navi/proto/h2/[frame, hpack]
import ./support       # acceptClient (Windows-safe accept), hexToBytes

type Answer = object
  status: int
  fields: seq[(string, string)]
  pieces: seq[string]          ## each sent in a write of its own
  gapMs: int                   ## how long to wait before each piece but the first
  open: bool                   ## the body does not end; the client has to. (On h1 it would
                               ## be the end of the connection that ends it.)

const bombSize* = 4 shl 20

let
  brBomb = hexToBytes("9bffff3ff82700e2b14020f7fe07")        # `bombSize` zeros
  # {"ok":true}: gzip in br, the same without the end of the gzip, and gzip five times.
  stacked = hexToBytes("0b0f801f8b08000000000002ffab56cacf56b22a292a4dad0500905fd4a70b00000003")
  stackedCut = hexToBytes("8b0a801f8b08000000000002ffab56cacf56b22a292a4dad0503")
  five = hexToBytes("1f8b08000000000002ff93efe6600001a6ff93df3f4b60605cf67ff27d7bef8484986f" &
                    "f59f6aabdfb7b4ccc8ff1a2ffcfdfd9fcdb5bbfcde9c9ff43e3aacecd755fdcdb77f57" &
                    "1ceae45d1ed4f72a446f43d285d9354f1733066833acdd3de1b733d038001d05fd1757" &
                    "000000")

var hits*: Atomic[int]         ## requests answered since it was last reset

proc encoded(coding: string, pieces: varargs[string]): Answer =
  Answer(status: 200, fields: @[("content-encoding", coding)], pieces: @pieces)

proc answerTo(path: string): Answer =
  case path
  of "/bomb": encoded("br", brBomb)
  of "/stacked": encoded("gzip, identity, br", stacked)
  of "/stacked-lines":
    Answer(status: 200, pieces: @[stacked],
           fields: @[("content-encoding", "gzip"), ("content-encoding", "br")])
  of "/stacked-cut": encoded("gzip, br", stackedCut)
  of "/five": encoded("gzip, gzip, gzip, gzip, gzip", five)
  of "/six": encoded("gzip, gzip, gzip, gzip, gzip, gzip", five)
  of "/silent": Answer()           # takes the request, and that is all
  of "/held": Answer(status: 200, pieces: @["one"], open: true)
  of "/slow": Answer(status: 200, pieces: @["one", "two"], gapMs: 200)
  of "/events":                     # and the connection ends
    Answer(status: 200, fields: @[("content-type", "text/event-stream")],
           pieces: @["data: one\n\n"])
  of "/events-once":                # then nothing more: do not come back
    if hits.load == 0:
      Answer(status: 200, fields: @[("content-type", "text/event-stream")],
             pieces: @["data: last\n\n"])
    else: Answer(status: 204)
  of "/unknown": encoded("gzip, compress", "as it is")
  else: Answer(status: 200, pieces: @["ok"])

proc pickH2(ssl: SslPtr; output: ptr cstring; outlen: cstring; input: cstring;
            inlen: cuint; arg: pointer): cint {.cdecl.} =
  var h2 {.global.} = "\x02h2"
  output[] = cast[cstring](addr h2[1])
  cast[ptr char](outlen)[] = h2[0]
  cint(SSL_TLSEXT_ERR_OK)

proc serveH1(c: Socket) =
  while true:
    var head = ""
    while not head.endsWith("\r\n\r\n"):
      let b = c.recv(1)
      if b.len == 0: return
      head.add b
    let a = answerTo(head.split(' ')[1])
    hits.atomicInc
    if a.status == 0:
      while c.recv(4096).len > 0: discard
      return
    var lines = "HTTP/1.1 " & $a.status & " x\r\n"
    for (k, v) in a.fields: lines.add k & ": " & v & "\r\n"
    let bodiless = a.status == 204
    let bare = bodiless or a.open
    c.send(lines & (if bare: "\r\n" else: "transfer-encoding: chunked\r\n\r\n"), {})
    for i, p in a.pieces:
      if i > 0: sleep(a.gapMs)
      c.send(if bare: p else: toHex(p.len) & "\r\n" & p & "\r\n", {})
    if a.open:
      discard c.recv(1)
      return
    if not bodiless: c.send("0\r\n\r\n", {})

proc serveH2(c: Socket) =
  let dir = currentSourcePath.parentDir / "fixtures" / "tls"
  let ctx = newContext(verifyMode = CVerifyNone, certFile = dir / "localhost.cert.pem",
                       keyFile = dir / "localhost.key.pem")
  discard SSL_CTX_set_alpn_select_cb(ctx.context, pickH2, nil)
  ctx.wrapConnectedSocket(c, handshakeAsServer)
  c.send(encodeSettings([]), {})
  let enc = HpackEncoder()
  var dec = initHpackDecoder()
  var frames: FrameDecoder
  var preface = connectionPreface.len
  while true:
    let data = c.recv(16384)
    if data.len == 0: return
    let skip = min(preface, data.len)
    preface -= skip
    frames.feed(data[skip .. ^1])
    var f: Frame
    while frames.next(f):
      if f.typ == uint8(ftSettings) and (f.flags and flagAck) == 0:
        c.send(encodeSettingsAck(), {})
      if f.typ != uint8(ftHeaders): continue
      var path = ""
      for (k, v) in dec.decode(f.payload):
        if k == ":path": path = v
      let a = answerTo(path)
      hits.atomicInc
      if a.status == 0: continue
      let last = a.pieces.len == 0 and not a.open
      c.send(encodeHeaders(f.streamId, enc.encode(@[(":status", $a.status)] & a.fields),
                           endStream = last, endHeaders = true), {})
      for i, p in a.pieces:
        if i > 0: sleep(a.gapMs)
        c.send(encodeData(f.streamId, p, endStream = false), {})
      if not last and not a.open:
        c.send(encodeData(f.streamId, "", endStream = true), {})

proc serve(arg: tuple[c: SocketHandle, h2: bool]) {.thread.} =
  {.cast(gcsafe).}:
    let c = newSocket(arg.c, buffered = false)
    try:
      if arg.h2: c.serveH2() else: c.serveH1()
    except CatchableError: discard
    try: c.close()
    except CatchableError: discard

proc accepting(arg: tuple[l: SocketHandle, h2: bool]) {.thread.} =
  let l = newSocket(arg.l, buffered = false)
  while true:
    let c =
      try: l.acceptClient()
      except CatchableError: return
    createThread(create(Thread[(SocketHandle, bool)])[], serve, (c.getFd(), arg.h2))

proc startStreamed*(): array[2, string] =
  ## Returns the base URLs, for h1 and for h2. It runs until the process ends.
  for h2 in [false, true]:
    let l = newSocket(buffered = false)
    l.setSockOpt(OptReuseAddr, true)
    l.bindAddr(Port(0), "127.0.0.1")
    l.listen()
    result[ord(h2)] = (if h2: "https" else: "http") & "://127.0.0.1:" &
                      $l.getLocalAddr()[1].int
    createThread(create(Thread[(SocketHandle, bool)])[], accepting, (l.getFd(), h2))
