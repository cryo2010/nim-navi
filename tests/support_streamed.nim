## An origin for streamed_spec.nim: it answers by path, the same over HTTP/1.1 (`http://`)
## and HTTP/2 (`https://`). What the path stands for is in `answerTo`. Its twin over HTTP/3
## is tests/interop/http3/streamed_server.py, which reads the bodies from here. No leading
## 't', so the runner skips it.
import std/[atomics, net, openssl, os, strutils]
from std/nativesockets import SocketHandle
import navi/proto/h2/[frame, hpack]
import ./support       # acceptClient (Windows-safe accept), hexToBytes
import ./support_exit

type Answer = object
  status: int
  fields: seq[(string, string)]
  pieces: seq[string]          ## each sent in a write of its own
  gated: bool                  ## each but the first waits for a request of `/go`
  open: bool                   ## the body does not end; the client has to. (On h1 it would
                               ## be the end of the connection that ends it.)

var connected*: Atomic[int]     ## connections that have not ended

const bombSize* = 4 shl 20
const largeSize* = 64 shl 20

proc zstdZeros(size: int): string =
  ## A zstd frame of `size` zeros, in blocks of 128 KiB that repeat one byte.
  const blockSize = 128 shl 10
  result = "\x28\xB5\x2F\xFD\x00\x38"            # with a window of 128 KiB
  for i in 1 .. size div blockSize:
    let head = blockSize shl 3 or 1 shl 1 or ord(i == size div blockSize)
    for shift in [0, 8, 16]: result.add chr(head shr shift and 0xFF)
    result.add '\0'

let
  brBomb = hexToBytes("9bffff3ff82700e2b14020f7fe07")        # `bombSize` zeros
  # {"ok":true}: gzip in br, the same without the end of the gzip, and gzip five times.
  stacked = hexToBytes("0b0f801f8b08000000000002ffab56cacf56b22a292a4dad0500905fd4a70b00000003")
  stackedCut = hexToBytes("8b0a801f8b08000000000002ffab56cacf56b22a292a4dad0503")
  # 1 GiB of zeros: a zstd frame in gzip.
  hugeBomb = hexToBytes("1f8b0800000000000213edc3410900201405b08716308637af16fff104ede1069bb5" &
                        "4e76cb88aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" &
                        "aafebcbf17deef3ae206800000")
  five = hexToBytes("1f8b08000000000002ff93efe6600001a6ff93df3f4b60605cf67ff27d7bef8484986f" &
                    "f59f6aabdfb7b4ccc8ff1a2ffcfdfd9fcdb5bbfcde9c9ff43e3aacecd755fdcdb77f57" &
                    "1ceae45d1ed4f72a446f43d285d9354f1733066833acdd3de1b733d038001d05fd1757" &
                    "000000")

var
  hits: Atomic[int]            ## requests since `/reset`, not counting the likes of it
  going: Atomic[bool]          ## `/go` was asked for

let stackedSize* = stacked.len

proc encoded(coding: string, pieces: varargs[string]): Answer =
  Answer(status: 200, fields: @[("content-encoding", coding)], pieces: @pieces)

proc answerTo(path, lastId: string): Answer =
  ## `lastId` is the Last-Event-ID of the request, "none" without one.
  case path
  of "/reset":
    hits.store(0)
    Answer(status: 200)
  of "/count": Answer(status: 200, pieces: @[$hits.load])
  of "/go":
    going.store(true)
    Answer(status: 200)
  of "/bomb": encoded("br", brBomb)
  of "/huge": encoded("zstd, gzip", hugeBomb)
  of "/large": encoded("zstd", zstdZeros(largeSize))
  of "/stacked": encoded("gzip, identity, br", stacked)
  of "/stacked-lines":
    Answer(status: 200, pieces: @[stacked],
           fields: @[("content-encoding", "gzip"), ("content-encoding", "br")])
  of "/stacked-cut": encoded("gzip, br", stackedCut)
  of "/five": encoded("gzip, gzip, gzip, gzip, gzip", five)
  of "/six": encoded("gzip, gzip, gzip, gzip, gzip, gzip", five)
  of "/silent": Answer()           # takes the request, and that is all
  of "/held": Answer(status: 200, pieces: @["one"], open: true)
  of "/slow":
    going.store(false)
    Answer(status: 200, pieces: @["one", "two"], gated: true)
  of "/events":                     # and the connection ends
    Answer(status: 200, fields: @[("content-type", "text/event-stream")],
           pieces: @["data: one\n\n"])
  of "/events-once":                # then nothing more: do not come back
    if hits.load == 1: Answer(status: 204)
    else: Answer(status: 200, fields: @[("content-type", "text/event-stream")],
                 pieces: @["data: last\n\n"])
  of "/events-silent":              # it accepts the reconnect, and that is all
    if hits.load == 1: Answer()
    else: Answer(status: 200, fields: @[("content-type", "text/event-stream")],
                 pieces: @["data: one\n\n"])
  of "/events-held":                # and the stream stays open
    Answer(status: 200, fields: @[("content-type", "Text/Event-Stream ; charset=utf-8")],
           pieces: @["data: one\n\n"], open: true)
  of "/events-padded":              # an id with blanks around it
    Answer(status: 200, fields: @[("content-type", "text/event-stream")],
           pieces: @["id:  7 \t\ndata: [" & lastId & "]\n\n"])
  of "/events-blank":               # an id of nothing else
    Answer(status: 200, fields: @[("content-type", "text/event-stream")],
           pieces: @["id:  \t\ndata: [" & lastId & "]\n\n"])
  of "/events-not":                 # another type, which only starts like that of events
    Answer(status: 200, fields: @[("content-type", "text/event-streamx")],
           pieces: @["data: one\n\n"])
  of "/sized", "/refused":
    Answer(status: (if path == "/sized": 200 else: 404), pieces: @[stacked],
           fields: @[("content-encoding", "gzip, br"), ("content-length", $stackedSize)])
  of "/moved":                      # with a body that nobody gets to see
    Answer(status: 302, pieces: @[brBomb],
           fields: @[("location", "/"), ("content-encoding", "br")])
  of "/unknown": encoded("gzip, compress", "as it is")
  else: Answer(status: 200, pieces: @["ok"])

proc take(path: string, lastId = "none", verb = "GET"): Answer =
  result = answerTo(path, lastId)
  if verb == "HEAD": result.pieces = @[]
  if path notin ["/reset", "/count", "/go"]: hits.atomicInc

proc waitToGo() =
  for _ in 1 .. 10_000:
    if going.load: return
    sleep(1)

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
    if ' ' notin head: continue            # the chunks of a request's body
    var lastId = "none"
    for line in head.splitLines:
      if line.toLowerAscii.startsWith("last-event-id:"):
        lastId = line[len("last-event-id: ") .. ^1]
    let verb = head.split(' ')[0]
    if head.split(' ')[1] == "/whole":     # answers a chunked body only once it has it
      var body = ""
      while not body.endsWith("0\r\n\r\n"):
        let b = c.recv(1)
        if b.len == 0: return
        body.add b
    let a = take(head.split(' ')[1], lastId, verb)
    if a.status == 0:
      while c.recv(4096).len > 0: discard
      return
    var lines = "HTTP/1.1 " & $a.status & " x\r\n"
    for (k, v) in a.fields: lines.add k & ": " & v & "\r\n"
    let bodiless = a.status == 204 or verb == "HEAD"
    var bare = bodiless or a.open
    for (k, _) in a.fields: bare = bare or k == "content-length"
    c.send(lines & (if bare: "\r\n" else: "transfer-encoding: chunked\r\n\r\n"), {})
    for i, p in a.pieces:
      if i > 0 and a.gated: waitToGo()
      c.send(if bare: p else: toHex(p.len) & "\r\n" & p & "\r\n", {})
    if a.open:
      discard c.recv(1)
      return
    if not bare: c.send("0\r\n\r\n", {})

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
  var whole = 0'u32                 # the stream of a `/whole` whose body has not ended
  var preface = connectionPreface.len

  proc answer(id: uint32, path, lastId, verb: string) =
    let a = take(path, lastId, verb)
    if a.status == 0: return
    let last = a.pieces.len == 0 and not a.open
    c.send(encodeHeaders(id, enc.encode(@[(":status", $a.status)] & a.fields),
                         endStream = last, endHeaders = true), {})
    for i, p in a.pieces:
      if i > 0 and a.gated: waitToGo()
      c.send(encodeData(id, p, endStream = false), {})
    if not last and not a.open:
      c.send(encodeData(id, "", endStream = true), {})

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
      let ends = (f.flags and flagEndStream) != 0
      if f.typ == uint8(ftData) and ends and f.streamId == whole:
        answer(f.streamId, "/whole", "none", "POST")
      if f.typ != uint8(ftHeaders): continue
      var path, verb = ""
      var lastId = "none"
      for (k, v) in dec.decode(f.payload):
        case k
        of ":path": path = v
        of ":method": verb = v
        of "last-event-id": lastId = v
        else: discard
      if path == "/whole" and not ends: whole = f.streamId
      else: answer(f.streamId, path, lastId, verb)

proc serve(arg: tuple[c: SocketHandle, h2: bool]) {.thread.} =
  {.cast(gcsafe).}:
    let c = newSocket(arg.c, buffered = false)
    try:
      if arg.h2: c.serveH2() else: c.serveH1()
    except CatchableError: discard
    try: c.close()
    except CatchableError: discard
    connected.atomicDec

proc accepting(arg: tuple[l: SocketHandle, h2: bool]) {.thread.} =
  let l = newSocket(arg.l, buffered = false)
  while true:
    let c =
      try: l.acceptClient()
      except CatchableError: return
    connected.atomicInc
    startServing(serve, (c.getFd(), arg.h2))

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
