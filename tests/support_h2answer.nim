## An HTTP/2 origin over TLS whose answers are out of order, malformed or cut short, for
## h2_answer_spec.nim. The path says which; what is wrong comes in one write with what is
## right, so the client finds both in the same read.
import std/[atomics, net, openssl, os, strutils]
from std/nativesockets import SocketHandle, accept, osInvalidSocket
import navi/proto/h2/[frame, hpack]

var requests*, connections*: Atomic[int]   ## what arrived since they were last reset
var open*: Atomic[int]                     ## connections that have not ended
let silent = newSocket()                   ## it listens, but says nothing
silent.bindAddr(Port(0), "127.0.0.1")
silent.listen()
let away = "https://127.0.0.1:" & $silent.getLocalAddr()[1].int & "/"

proc pickAlpn(ssl: SslPtr; output: ptr cstring; outlen: cstring; input: cstring;
              inlen: cuint; arg: pointer): cint {.cdecl.} =
  var h2 {.global.} = "\x02h2"
  output[] = cast[cstring](addr h2[1])
  cast[ptr char](outlen)[] = h2[0]
  cint(SSL_TLSEXT_ERR_OK)

proc answer(path: string, sid: uint32, enc: HpackEncoder): string =
  proc head(fields: openArray[HeaderPair], last = false): string =
    encodeHeaders(sid, enc.encode(fields), endStream = last, endHeaders = true)
  proc body(s: string): string = encodeData(sid, s, endStream = true)
  let refusal = encodeRstStream(sid, errRefusedStream)
  let ok = head([(":status", "200"), ("content-length", "4")])
  case path
  of "/ok": ok & body("fine")
  of "/open": ok & encodeData(sid, "fi", endStream = false)    # and no more
  of "/data-first": body("early")
  of "/data-1xx": head([(":status", "103")]) & encodeData(sid, "early", endStream = false) & ok & body("fine")
  of "/two-lengths": head([(":status", "200"), ("content-length", "4"), ("content-length", "5")]) & body("fine")
  of "/two-status": head([(":status", "200"), (":status", "404")]) & body("fine")
  of "/newline": head([(":status", "200"), ("x", "a\r\nset-cookie: b=c")]) & body("fine")
  of "/short": ok & body("fin")
  # The server gives up in the middle.
  of "/reset": ok & encodeData(sid, "fi", endStream = false) & encodeRstStream(sid, errCancel)
  of "/reset-head": head([(":status", "200")]) & encodeRstStream(sid, errCancel)
  of "/reset-event":
    head([(":status", "200"), ("content-type", "text/event-stream")]) &
      encodeData(sid, "data: one\n\n", endStream = false) & encodeRstStream(sid, errCancel)
  of "/reset-ws":
    head([(":status", "200")]) & encodeData(sid, "\x81\x02hi", endStream = false) &
      encodeRstStream(sid, errCancel)
  # The server says that it did not process the request, but something of the answer was there.
  of "/refused-103": head([(":status", "103")]) & refusal
  of "/refused-200": ok & encodeData(sid, "fi", endStream = false) & refusal
  of "/goaway-200":
    ok & encodeData(sid, "fi", endStream = false) & encodeGoAway(0, errNoError)
  # Responses that have no content, with some.
  of "/204": head([(":status", "204")]) & body("junk")
  of "/304": head([(":status", "304"), ("content-length", "9")]) & body("junk")
  of "/204-on": head([(":status", "204")]) & encodeData(sid, "junk", endStream = false)
  # No answer, but only on the first connection.
  of "/stuck": (if connections.load == 1: "" else: ok & body("fine"))
  # The rest of it comes when the client gives another stream up.
  of "/begun": ok & encodeData(sid, "fi", endStream = false)
  # Here it is so.
  of "/refused-once": (if requests.load == 1: refusal else: ok & body("fine"))
  # The response is complete, whatever becomes of the connection.
  of "/then-error": ok & body("fine") & encodeWindowUpdate(0, 0)
  of "/then-goaway": ok & body("fine") & encodeGoAway(0, errProtocolError)
  of "/away": head([(":status", "302"), ("location", away)], last = true)
  of "/last": encodePing("12345678") & ok & body("fine") & encodeGoAway(sid, errNoError)
  of "/late-headers": ok & body("fine") & head([("x-late", "1")], last = true)
  else: ""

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
      c.send(encodeSettings([(settingsEnableConnectProtocol, 1'u32)]), {})
      let enc = HpackEncoder()
      var dec = initHpackDecoder()
      var frames: FrameDecoder
      var preface = connectionPreface.len
      var path, verb = ""
      var begun = 0'u32
      while true:
        let data = c.recv(16384)
        if data.len == 0: break
        let skip = min(preface, data.len)
        preface -= skip
        frames.feed(data[skip .. ^1])
        var f: Frame
        while frames.next(f):
          if f.typ == uint8(ftSettings) and (f.flags and flagAck) == 0:
            c.send(encodeSettingsAck(), {})
          elif f.typ == uint8(ftHeaders):
            for (k, v) in dec.decode(f.payload):
              if k == ":path": path = v
              if k == ":method": verb = v
          if f.typ == uint8(ftRstStream) and begun != 0:
            c.send(encodeData(begun, "ne", endStream = true), {})
            begun = 0
          if f.typ == uint8(ftHeaders) and verb == "CONNECT" or
             f.typ in {uint8(ftHeaders), uint8(ftData)} and (f.flags and flagEndStream) != 0:
            requests.atomicInc
            if path == "/begun": begun = f.streamId
            c.send(answer(path, f.streamId, enc), {})
    except CatchableError: discard
    try: c.close()
    except CatchableError: discard
    open.atomicDec

proc accepting(l: SocketHandle) {.thread.} =
  while true:
    let (fd, _) = accept(l)
    if fd == osInvalidSocket: return
    connections.atomicInc
    open.atomicInc
    createThread(create(Thread[SocketHandle])[], serve, fd)

proc startAnswers*(): string =
  ## Returns the base URL. It runs until the process ends.
  let l = newSocket(buffered = false)
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  result = "https://127.0.0.1:" & $l.getLocalAddr()[1].int
  createThread(create(Thread[SocketHandle])[], accepting, l.getFd())
