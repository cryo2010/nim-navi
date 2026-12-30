## A WebSocket server for ws_wire_spec.nim that says exactly what it is told to, whether it
## is a WebSocket's to say or not, over http/1.1 or in an HTTP/2 tunnel (TLS, RFC 8441).
## One connection, on a thread of its own.
import std/[nativesockets, net, openssl, os, strutils]
import ./[support_port, support_shared]
import navi/proto/ws
import navi/proto/h2/[frame, hpack]
export encodeWindowUpdate, encodeHeaders

type
  WsPeerEnd* = enum
    peStay        ## keep the connection until the client closes it
    peHangUp      ## close it
    peSilent      ## never answer the handshake
    peNoSettings  ## h2: not even send the SETTINGS that come before it
    peGarbage     ## h2: go on with bytes that are not TLS
    peNoTunnel    ## h2: the answer to the handshake ends the stream
    peReset       ## h2: when the client sends something, say "late" and reset the stream
    peGoAway      ## h2: GOAWAY, and close the connection
  WsPeerPart* = object
    ## What to do after the handshake: send `say`, and with `ack` (h1) wait until the client
    ## has sent something.
    say*: string
    ack*: bool
  WsPeerPlan* = object
    h2*: bool
    interim*: string           ## h1: sent ahead of the 101
    fields*: seq[(string, string)]   ## added to the answer to the handshake
    parts*: seq[WsPeerPart]
    raw*: string               ## h2: frames to send behind them
    ends*: WsPeerEnd
  PeerObj = object
    plan: WsPeerPlan
    got, request: SharedText
    thread: Thread[ptr PeerObj]
  WsPeer* = ref object
    port*: int
    shared: ptr PeerObj

proc hear(c: Socket, size = 16384): string =
  ## What the client sends next, "" at its end. A test that has failed may leave its
  ## WebSocket open: `ended` must not wait for that one for good.
  var fds = @[c.getFd]
  if selectRead(fds, 15_000) == 0: raise newException(IOError, "the client is silent")
  c.recv(size)

proc serveH1(p: ptr PeerObj, c: Socket) =
  var request = ""
  while "\r\n\r\n" notin request:
    let b = c.hear(1)
    if b.len == 0: return
    request.add b
  p.request.add request
  if p.plan.ends == peSilent:
    discard c.hear(1)
    return
  var key = ""
  for line in request.splitLines:
    if line.toLowerAscii.startsWith("sec-websocket-key:"): key = line.split(':', 1)[1].strip
  var head = p.plan.interim & "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" &
             "Connection: Upgrade\r\nSec-WebSocket-Accept: " & acceptFor(key) & "\r\n"
  for (name, value) in p.plan.fields: head.add name & ": " & value & "\r\n"
  c.send(head & "\r\n", {})
  for part in p.plan.parts:
    c.send(part.say, {})
    if part.ack: p.got.add c.hear()
  if p.plan.ends == peHangUp:
    hangUp(c.getFd)
    return
  while true:
    let data = c.hear()
    if data.len == 0: break
    p.got.add data

proc pickAlpn(ssl: SslPtr; output: ptr cstring; outlen: cstring; input: cstring;
              inlen: cuint; arg: pointer): cint {.cdecl.} =
  var h2 {.global.} = "\x02h2"
  output[] = cast[cstring](addr h2[1])
  cast[ptr char](outlen)[] = h2[0]
  cint(SSL_TLSEXT_ERR_OK)

proc sayGoodbye(c: Socket) =
  ## A close_notify, without which the end of a TLS connection is an error.
  discard SSL_shutdown(c.sslHandle)

proc serveH2(p: ptr PeerObj, c: Socket) =
  let dir = currentSourcePath.parentDir / "fixtures" / "tls"
  let ctx = newContext(verifyMode = CVerifyNone, certFile = dir / "localhost.cert.pem",
                       keyFile = dir / "localhost.key.pem")
  discard SSL_CTX_set_alpn_select_cb(ctx.context, pickAlpn, nil)
  ctx.wrapConnectedSocket(c, handshakeAsServer)
  if p.plan.ends == peNoSettings:
    while c.hear().len > 0: discard
    return
  c.send(encodeSettings({settingsEnableConnectProtocol: 1'u32}), {})
  var dec = initHpackDecoder()
  var frames: FrameDecoder
  var preface = connectionPreface.len
  var wasReset = false
  while true:
    let data = c.hear()
    if data.len == 0: break
    let skip = min(preface, data.len)
    preface -= skip
    frames.feed(data[skip .. ^1])
    var f: frame.Frame
    while frames.next(f):
      if f.typ == uint8(ftSettings) and (f.flags and flagAck) == 0:
        c.send(encodeSettingsAck(), {})
      elif f.typ == uint8(ftData):
        p.got.add f.payload
        if p.plan.ends == peReset and not wasReset:
          wasReset = true
          c.send(encodeData(f.streamId, encodeFrame(opText, "late", masked = false),
                            endStream = false) & encodeRstStream(f.streamId, errCancel), {})
      elif f.typ == uint8(ftHeaders):
        let sid = f.streamId
        for (k, v) in dec.decode(f.payload): p.request.add k & ": " & v & "\r\n"
        if p.plan.ends == peSilent: continue
        var fields = @[(":status", "200")]
        for (name, value) in p.plan.fields: fields.add (name.toLowerAscii, value)
        c.send(encodeHeaders(sid, HpackEncoder().encode(fields),
                             endStream = p.plan.ends == peNoTunnel, endHeaders = true), {})
        for part in p.plan.parts:
          if part.say.len > 0: c.send(encodeData(sid, part.say, endStream = false), {})
        c.send(p.plan.raw, {})
        case p.plan.ends
        of peHangUp:
          c.sayGoodbye()
          hangUp(c.getFd)
          return
        of peGoAway:
          c.send(encodeGoAway(0, errNoError), {})
          c.sayGoodbye()
          hangUp(c.getFd)
          return
        of peGarbage: newSocket(c.getFd, buffered = false).send("not a TLS record", {})
        else: discard

proc serve(p: ptr PeerObj) {.thread.} =
  {.cast(gcsafe).}:
    let listener = listenAnywhere()
    var c: Socket
    listener.accept(c)
    listener.close()
    try: (if p.plan.h2: p.serveH2(c) else: p.serveH1(c))
    except CatchableError: discard           # the client went away
    if p.plan.ends notin {peHangUp, peGoAway}:      # those have closed it
      try: c.close()
      except CatchableError: discard

proc startWsPeer*(plan: WsPeerPlan): WsPeer =
  result = WsPeer(shared: createShared(PeerObj))
  result.shared.plan = plan
  createThread(result.shared.thread, serve, result.shared)
  result.port = awaitPort()

proc url*(peer: WsPeer): string =
  (if peer.shared.plan.h2: "wss" else: "ws") & "://127.0.0.1:" & $peer.port & "/"

proc ended*(peer: WsPeer): tuple[request: string, frames: seq[ws.Frame]] =
  ## Wait until the client is gone: the head of its handshake, and all the WebSocket
  ## frames that it sent.
  joinThread(peer.shared.thread)
  result.request = peer.shared.request.take()
  var dec: WsDecoder
  dec.feed(peer.shared.got.take())
  var f: ws.Frame
  while dec.next(f): result.frames.add f
  reset(peer.shared[])
  deallocShared(peer.shared)
