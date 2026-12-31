## Shared WebSocket test servers, used by test_ws / test_ws_async / test_ws_chronos.
## Kept out of support.nim so that importing support.nim does not drag in
## navi/proto/ws (and its checksums/sha1 dependency) for tests that only need an
## HTTP server -- e.g. the codec leak check, which compiles with a bare `nim c`
## that has no nimble dependency paths. Filename has no leading 't' so the runner
## does not treat it as a suite.

import std/[net, strutils, os]
from std/nativesockets import setSockOptInt, send
when defined(posix): from std/posix import SO_RCVBUF, SOL_SOCKET
else:
  from std/winlean import SOL_SOCKET
  const SO_RCVBUF = 0x1002           # winlean lacks it
import ./[support_port, support_shared]
export support_shared
import navi/proto/ws   # sans-io WS core (handshake + frame codec)
import navi/core/headers   # maxHeaderListBytes: the head cap the flood server passes

# --- WebSocket test servers (shared by test_ws / test_ws_async / test_ws_chronos) --
# One in-process server per behavior, built from navi's sans-io WS core (server
# frames unmasked). Each binds an ephemeral loopback port and reports it via a
# `var int`, so concurrent test files never collide on a fixed port. Living here
# (not copy-pasted per backend file) means a fix reaches every backend at once.
#
# WS servers use `buffered = false` sockets and `server.accept` (not `acceptClient`,
# whose Windows path returns a buffered socket): interactive small frames must not
# wait for a full buffer, and IPv4 loopback avoids the IPv6-accept bug acceptClient
# works around.

type WsSrv* = object
  ready: ptr bool
  portOut: ptr int
  sawEof: ptr bool     ## optional: set to whether the client tore the transport down
  echoBody: ptr SharedText ## optional: gets "body:" and the body of the client's close echo
  rcvBuf: int          ## the receive buffer of the connection; 0 for the default
  closeBody: ptr SharedText  ## optional: the payload of the close frame the client sent back
  cert, key: string    ## PEM files, for a server that speaks TLS

proc wsBind(ctx: WsSrv): Socket =
  ## Ephemeral loopback listener; report the bound port, then mark ready.
  result = newSocket(buffered = false)
  result.setSockOpt(OptReuseAddr, true)
  if ctx.rcvBuf > 0:
    setSockOptInt(result.getFd, SOL_SOCKET.int, SO_RCVBUF.int, ctx.rcvBuf)
  result.bindAddr(Port(0), "127.0.0.1")
  result.listen()
  ctx.portOut[] = result.getLocalAddr()[1].int
  ctx.ready[] = true

proc wsReadHead(c: Socket): string =
  ## Read the client's HTTP upgrade request up to the blank line; "" if the peer
  ## disconnected mid-request (EOF or a recv error on an abrupt close).
  try:
    while "\r\n\r\n" notin result:
      let b = c.recv(1)
      if b.len == 0: return ""
      result.add b
  except CatchableError: return ""

proc wsHandshake(c: Socket, early = ""): bool =
  ## Read the upgrade request and answer with the RFC 6455 101 accept, and `early` in the
  ## same write. False if the client vanished before completing the request.
  let head = wsReadHead(c)
  if head.len == 0: return false
  var key = ""
  for line in head.splitLines:
    let i = line.find(':')
    if i > 0 and cmpIgnoreCase(line[0 ..< i].strip, "sec-websocket-key") == 0:
      key = line[i + 1 .. ^1].strip
  c.send("HTTP/1.1 101 Switching Protocols\r\n" &
         "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
         "Sec-WebSocket-Accept: " & acceptFor(key) & "\r\n\r\n" & early)
  true

template wsAcceptOne(ctx: WsSrv, server, c: untyped; body: untyped) =
  ## Bind, accept one connection, run `body`, then tear both down.
  # The files first: once the port is known, a test that ends early takes them with it.
  let tls = if ctx.cert.len > 0: newContext(verifyMode = CVerifyNone, certFile = ctx.cert,
                                            keyFile = ctx.key)
            else: nil
  let server = wsBind(ctx)
  var c: Socket
  server.accept(c)
  if tls != nil: tls.wrapConnectedSocket(c, handshakeAsServer)
  body
  c.close(); server.close()

proc serveWsEcho(ctx: WsSrv) {.thread.} =
  ## Echo text/binary, pong pings, reply to "please fragment" with two fragments,
  ## and send a server-initiated close on "bye".
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      var dec: WsDecoder
      var running = true
      while running:
        var f: Frame
        while not dec.next(f):
          let chunk = c.recv(4096)
          if chunk.len == 0: running = false; break
          dec.feed(chunk)
        if not running: break
        case f.opcode
        of opText:
          if f.payload == "please fragment":
            c.send(encodeFrame(opText, "frag", masked = false, fin = false))
            c.send(encodeFrame(opContinuation, "-ment", masked = false, fin = true))
          elif f.payload == "bye":
            c.send(encodeFrame(opClose, closePayload(closeNormal), masked = false))
            running = false
          else:
            c.send(encodeFrame(opText, f.payload, masked = false))
        of opBinary: c.send(encodeFrame(opBinary, f.payload, masked = false))
        of opPing: c.send(encodeFrame(opPong, f.payload, masked = false))
        of opClose: running = false
        else: discard

proc serveWsSilent(ctx: WsSrv) {.thread.} =
  ## Handshake, then never respond (ignore pings), reading and discarding until the
  ## client gives up -- a client with keepalive must time out and drop us.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      try:                                   # an abrupt client close can raise here
        while c.recv(4096).len > 0: discard  # rather than returning EOF; don't die
      except CatchableError: discard         # in-thread (trips AddressSanitizer's join)

const wsLateMs* = 700

proc serveWsLate(ctx: WsSrv) {.thread.} =
  ## Handshake, send one text frame after `wsLateMs`, then read nothing until the
  ## client is gone (a `send` of `wsLateMs` later notices).
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      sleep(wsLateMs)
      try:
        c.send(encodeFrame(opText, "late", masked = false), flags = {})
        for _ in 1 .. 100:
          sleep(50)
          c.send(encodeFrame(opPing, "", masked = false), flags = {})
      except CatchableError: discard

proc serveWsStall(ctx: WsSrv) {.thread.} =
  ## Accept and read the upgrade request but never send the 101, so the client's
  ## open blocks until its timeout fires; then hold briefly and tear down.
  wsAcceptOne(ctx, server, c):
    discard wsReadHead(c)
    sleep(2000)     # hold past the client's connect timeout

proc serveWsPingCounter(ctx: WsSrv) {.thread.} =
  ## Pong every ping, and after the second ping send a text message -- so a client
  ## with keepalive stays alive across pings and finally receives it.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      var dec: WsDecoder
      var pings = 0
      var running = true
      while running:
        var f: Frame
        while not dec.next(f):
          let chunk = c.recv(4096)
          if chunk.len == 0: running = false; break
          dec.feed(chunk)
        if not running: break
        case f.opcode
        of opPing:
          c.send(encodeFrame(opPong, f.payload, masked = false))
          inc pings
          if pings == 2: c.send(encodeFrame(opText, "alive", masked = false))
        of opClose: running = false
        else: discard

proc serveWsStreamEcho(ctx: WsSrv) {.thread.} =
  ## Reassemble messages and, on the text trigger "fragment", reply with a
  ## 3-fragment message; otherwise echo the whole message as one frame.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      var dec: WsDecoder
      var asmb: WsAssembler
      var running = true
      while running:
        var f: Frame
        while not dec.next(f):
          let chunk = c.recv(4096)
          if chunk.len == 0: running = false; break
          dec.feed(chunk)
        if not running: break
        let o = asmb.offer(f)
        case o.reply
        of wrPong: c.send(encodeFrame(opPong, o.replyPayload, masked = false))
        of wrCloseEcho: running = false
        of wrNone: discard
        if o.ready:
          case o.message.kind
          of wmText:
            if o.message.data == "fragment":
              c.send(encodeFrame(opText, "one", masked = false, fin = false))
              c.send(encodeFrame(opContinuation, "-two", masked = false, fin = false))
              c.send(encodeFrame(opContinuation, "-three", masked = false, fin = true))
            else:
              c.send(encodeFrame(opText, o.message.data, masked = false))
          of wmBinary: c.send(encodeFrame(opBinary, o.message.data, masked = false))
          of wmClose: running = false

proc serveWsMisbehave(ctx: WsSrv) {.thread.} =
  ## Handshake, then answer the client's first text frame with the deliberately
  ## broken reply its payload names, and watch what the client does next: `sawEof`
  ## records whether it tore the transport down within a second, which is what a
  ## protocol error must do (a leaked transport would just stay open).
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      var dec: WsDecoder
      var cmd = ""
      var alive = true
      while alive and cmd.len == 0:
        var f: Frame
        while not dec.next(f):
          let chunk = c.recv(4096)
          if chunk.len == 0:
            alive = false
            break
          dec.feed(chunk)
        if not alive: break
        if f.opcode == opText: cmd = f.payload
      case cmd
      of "masked":        # RFC 6455 5.1: a server-to-client frame must not be masked
        c.send(encodeFrame(opText, "nope", masked = true))
      of "badutf8":       # RFC 6455 8.1: a text message must be valid UTF-8
        c.send(encodeFrame(opText, "\xff\xfe", masked = false))
      of "orphan":        # RFC 6455 5.4: a continuation with no message open
        c.send(encodeFrame(opContinuation, "x", masked = false, fin = true))
      of "datamid":       # RFC 6455 5.4: a data frame where a continuation is due
        c.send(encodeFrame(opText, "aa", masked = false, fin = false))
        c.send(encodeFrame(opText, "bb", masked = false, fin = true))
      of "splitbad":      # a surrogate (U+D800) split across two frames: invalid
        c.send(encodeFrame(opText, "\xed\xa0", masked = false, fin = false))
        c.send(encodeFrame(opContinuation, "\x80", masked = false, fin = true))
      of "splitok":       # U+1F4A9 split across two frames: valid, must be accepted
        c.send(encodeFrame(opText, "\xf0\x9f", masked = false, fin = false))
        c.send(encodeFrame(opContinuation, "\x92\xa9", masked = false, fin = true))
      of "closebad":      # RFC 6455 7.4: a close code that must never be sent (1006)
        c.send(encodeFrame(opClose, closePayload(closeAbnormal), masked = false))
      of "closeshort":    # RFC 6455 5.5.1: a close body is empty or >= 2 bytes
        c.send(encodeFrame(opClose, "\x03", masked = false))
      of "midclosebad":   # a close with a reserved code interrupts a streamed message
        c.send(encodeFrame(opText, "aa", masked = false, fin = false))
        c.send(encodeFrame(opClose, closePayload(closeAbnormal), masked = false))
      of "midcloseok":    # a valid close interrupts a streamed message
        c.send(encodeFrame(opText, "aa", masked = false, fin = false))
        c.send(encodeFrame(opClose, closePayload(closeGoingAway, "later"), masked = false))
      of "closeutf8":     # RFC 6455 8.1: a close reason must be valid UTF-8
        c.send(encodeFrame(opClose, closePayload(closeNormal, "\xff"), masked = false))
      of "midcloseutf8":  # the same bad reason, interrupting a streamed message
        c.send(encodeFrame(opText, "aa", masked = false, fin = false))
        c.send(encodeFrame(opClose, closePayload(closeNormal, "\xff"), masked = false))
      of "closemasked":   # RFC 6455 5.1: a server frame must not be masked
        c.send(encodeFrame(opClose, closePayload(closeNormal), masked = true))
      of "midclosemasked":  # the same masked close, interrupting a streamed message
        c.send(encodeFrame(opText, "aa", masked = false, fin = false))
        c.send(encodeFrame(opClose, closePayload(closeNormal), masked = true))
      of "eofnow":        # drop the transport with no close frame (abnormal closure)
        discard           # wsAcceptOne closes the socket on the way out
      else: discard
      if (ctx.sawEof != nil or ctx.closeBody != nil) and cmd != "eofnow":
        if ctx.sawEof != nil: ctx.sawEof[] = false
        # Decode what the client sends back so a test can assert on its close frame
        # (a protocol error must answer 1002, never echo the bad frame).
        var back: WsDecoder
        var gotClose = false
        try:
          while true:
            let b = c.recv(4096, timeout = 1500)   # bounded: never hang the suite
            if b.len == 0:
              if ctx.sawEof != nil: ctx.sawEof[] = true
              break
            back.feed(b)
            var rf: Frame
            while back.next(rf):
              if rf.opcode == opClose and not gotClose:
                gotClose = true
                if ctx.closeBody != nil: ctx.closeBody[].add rf.payload
        except CatchableError: discard             # timeout: the client kept it open

proc serveWsCodelessClose(ctx: WsSrv) {.thread.} =
  ## Handshake, then answer the client's first frame with a close frame carrying NO
  ## status code (an empty body, explicitly legal per RFC 6455 5.5.1), and record the
  ## body of the client's close echo in `echoBody`, after "body:". The echo must be empty too: the
  ## client reports the close as 1005, but 1005 is reserved for local use and must
  ## never go on the wire (7.4.1), so it may not be written into the reply.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      var dec: WsDecoder
      var f: Frame
      var alive = true
      while alive and not dec.next(f):
        let chunk = c.recv(4096)
        if chunk.len == 0: alive = false
        else: dec.feed(chunk)
      if alive:
        c.send(encodeFrame(opClose, "", masked = false))   # no status code at all
        var echoed = "<no close echo>"
        try:
          var g: Frame
          var got = false
          while true:
            if dec.next(g): got = true; break
            let chunk = c.recv(4096, timeout = 1500)       # bounded: never hang the suite
            if chunk.len == 0: break
            dec.feed(chunk)
          if got and g.opcode == opClose: echoed = "body:" & g.payload
        except CatchableError: discard                     # timeout: treat as no echo
        if ctx.echoBody != nil: ctx.echoBody[].add echoed

proc serveWsHeaderFlood(ctx: WsSrv) {.thread.} =
  ## Read the upgrade request, then answer with a 101 status line and a header field
  ## that never ends: an endless run of non-CRLF bytes, no terminating blank line. A
  ## client that accumulates the head unbounded grows its buffer until the process
  ## dies (#406); navi must raise HeaderTooLargeError and drop the connection.
  ##
  ## Sent with `flags = {}`: std/net's default SafeDisconn swallows the peer reset
  ## without advancing the write offset, so the loop would spin once the client has
  ## gone (see tests/test_sse_cap.nim). The send count is bounded too, so the thread
  ## always returns for joinThread.
  wsAcceptOne(ctx, server, c):
    if wsReadHead(c).len > 0:
      try:
        const blob = 16 * 1024
        c.send("HTTP/1.1 101 Switching Protocols\r\nX: ", flags = {})
        let junk = repeat('x', blob)
        for _ in 0 ..< maxHeaderListBytes div blob + 16:
          c.send(junk, flags = {})
      except CatchableError: discard          # the client tore us down: expected

proc serveWsLastWords(ctx: WsSrv) {.thread.} =
  ## Handshake, then everything at once: three messages with pings in between and a
  ## close, on a connection that is gone by the time the client gets to the pings.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      var all = ""
      for m in ["one", "two", "three"]:
        all.add encodeFrame(opText, m, masked = false)
        all.add encodeFrame(opPing, "?", masked = false)
      all.add encodeFrame(opClose, closePayload(closeGoingAway), masked = false)
      c.send(all)

const wsEarlyTexts* = ["{\n \"a\": 1\n}", "ten bytes\n", "0123456789"]

proc serveWsEarly(ctx: WsSrv) {.thread.} =
  ## The handshake and `wsEarlyTexts` in one write. The length byte of the last two is an
  ## LF as well.
  wsAcceptOne(ctx, server, c):
    var all = ""
    for text in wsEarlyTexts: all.add encodeFrame(opText, text, masked = false)
    if wsHandshake(c, all):
      try:
        while c.recv(4096).len > 0: discard
      except CatchableError: discard

proc serveWsProtocol(ctx: WsSrv) {.thread.} =
  ## Select the last offered subprotocol; answer 403 when none is offered. Reports in
  ## `closeBody` what the client left behind after the handshake ("" for a bare EOF).
  wsAcceptOne(ctx, server, c):
    let head = wsReadHead(c)
    var key, offered = ""
    for line in head.splitLines:
      let (name, value, ok) = parseHeaderLine(line)
      if ok and cmpIgnoreCase(name, "sec-websocket-key") == 0: key = value
      if ok and cmpIgnoreCase(name, "sec-websocket-protocol") == 0: offered = value
    if offered.len == 0:
      c.send("HTTP/1.1 403 Forbidden\r\nX-Reason: no protocol\r\nContent-Length: 0\r\n\r\n")
    else:
      c.send("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" &
             "Connection: Upgrade\r\nSec-WebSocket-Accept: " & acceptFor(key) &
             "\r\nSec-WebSocket-Protocol: " & offered.split(',')[^1].strip & "\r\n\r\n")
      try:
        while true:
          let b = c.recv(4096)
          if b.len == 0: break
          ctx.closeBody[].add b
      except CatchableError: discard

proc serveWsHalves(ctx: WsSrv) {.thread.} =
  ## Handshake, then the texts "0" .. "149", each in two pieces a moment apart, and a close.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      try:
        for i in 0 ..< 150:
          let f = encodeFrame(opText, $i, masked = false)
          c.send(f[0 .. 0], flags = {})
          sleep(3)
          c.send(f[1 .. ^1], flags = {})
          sleep(3)
        c.send(encodeFrame(opClose, closePayload(closeNormal), masked = false), flags = {})
        discard c.recv(4096)
      except CatchableError: discard

proc serveWsDeaf(ctx: WsSrv) {.thread.} =
  ## Handshake, read the client's first bytes and then nothing more, but go on talking:
  ## a ping and a text. Once the client has gone away the text is no longer awaited.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      try:
        discard c.recv(1)
        for i in 0 ..< 3:
          c.send(encodeFrame(opPing, $i, masked = false), flags = {})
          c.send(encodeFrame(opText, $i, masked = false), flags = {})
        for _ in 1 .. 200:
          sleep(50)
          c.send(encodeFrame(opPong, "", masked = false), flags = {})
      except CatchableError: discard

proc serveWsSlow(ctx: WsSrv) {.thread.} =
  ## Handshake, read one message at 1.5 MB/s, and answer its length only then. Pings
  ## that come with it are not answered.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      try:
        var dec: WsDecoder
        var f: Frame
        var pace = startPace()
        while true:
          if dec.next(f):
            if f.opcode == opText: break
            continue
          let chunk = c.recv(4096)
          if chunk.len == 0: break
          dec.feed(chunk)
          pace.keep(chunk.len)
        c.send(encodeFrame(opText, $f.payload.len, masked = false), flags = {})
        discard c.recv(4096)
      except CatchableError: discard

proc serveWsBreak(ctx: WsSrv) {.thread.} =
  ## Handshake and one message, then nothing but noise on the connection, below TLS if
  ## that is in use, and wait until the client is gone: `sawEof`.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      try:
        c.send(encodeFrame(opText, "one", masked = false), flags = {})
        discard c.recv(1)                    # the client's go-ahead
        var noise = repeat('\xff', 64)
        discard c.getFd.send(addr noise[0], noise.len.cint, 0'i32)
        while c.recv(4096, timeout = 3000).len > 0: discard
        ctx.sawEof[] = true
      except TimeoutError: discard
      except CatchableError: ctx.sawEof[] = true

proc serveWsBurst(ctx: WsSrv) {.thread.} =
  ## Handshake, then all of this in one write: a text, a ping, another text, a text in
  ## two fragments with a ping in between. `closeBody` is all that the client sends.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      try:
        c.send(encodeFrame(opText, "one", masked = false) &
               encodeFrame(opPing, "?", masked = false) &
               encodeFrame(opText, "two", masked = false) &
               encodeFrame(opText, "a", masked = false, fin = false) &
               encodeFrame(opPing, "?", masked = false) &
               encodeFrame(opContinuation, "b", masked = false), flags = {})
        while true:
          let b = c.recv(4096)
          if b.len == 0: break
          ctx.closeBody[].add b
      except CatchableError: discard

proc serveWsEmpty(ctx: WsSrv) {.thread.} =
  ## Handshake, then what the client's text names. "gaps": a message with many frames that
  ## carry nothing, and a second message. "flood" and "drip": a message that never gets
  ## beyond "x", as fast as it goes and one frame every 50 ms, until the client is gone.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      proc part(op: Opcode, data: string, fin = false): string =
        encodeFrame(op, data, masked = false, fin = fin)
      try:
        var dec: WsDecoder
        var f: Frame
        while not dec.next(f): dec.feed(c.recv(4096))
        let nothing = part(opContinuation, "")
        if f.payload == "gaps":
          c.send(part(opText, "") & part(opContinuation, "a") & nothing.repeat(1000) &
                 part(opContinuation, "b") & part(opPing, "", fin = true) & nothing &
                 part(opContinuation, "", fin = true) &
                 part(opText, "", fin = true) & part(opText, "next", fin = true), flags = {})
          while c.recv(4096).len > 0: discard
        else:
          c.send(part(opText, "x"), flags = {})
          let flood = f.payload == "flood"
          let more = if flood: nothing.repeat(8000) else: nothing
          for _ in 1 .. (if flood: 1_000_000 else: 400):
            c.send(more, flags = {})
            if not flood: sleep(50)
      except CatchableError: discard

proc serveWsTorn(ctx: WsSrv) {.thread.} =
  ## Over TLS: handshake and one message, then no more than the first bytes of a record.
  wsAcceptOne(ctx, server, c):
    if wsHandshake(c):
      try:
        c.send(encodeFrame(opText, "one", masked = false), flags = {})
        var torn = "\x17\x03\x03\x00\x40abc"
        discard c.getFd.send(addr torn[0], torn.len.cint, 0'i32)
        while c.recv(4096, timeout = 8000).len > 0: discard
      except CatchableError: discard

proc startWs(th: var Thread[WsSrv], run: proc(ctx: WsSrv) {.thread.}, port: var int,
             rcvBuf = 0, cert = "", key = "") =
  ## Launch a WS server on an ephemeral port, write it to `port` (a mutable `var`),
  ## and block until it is listening.
  var ready = false
  createThread(th, run, WsSrv(ready: addr ready, portOut: addr port, rcvBuf: rcvBuf,
                             cert: cert, key: key))
  while not ready: sleep(1)

proc startWsEcho*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsEcho, port)
proc startWsSilent*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsSilent, port)
proc startWsStall*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsStall, port)
proc startWsLate*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsLate, port)
proc startWsHalves*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsHalves, port)
proc startWsDeaf*(th: var Thread[WsSrv], port: var int, cert = "", key = "") =
  startWs(th, serveWsDeaf, port, cert = cert, key = key)
proc startWsSlow*(th: var Thread[WsSrv], port: var int) =
  # The small buffer because what the server's system has taken counts as taken.
  startWs(th, serveWsSlow, port, rcvBuf = 8192)
proc startWsEmpty*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsEmpty, port)
proc startWsTorn*(th: var Thread[WsSrv], port: var int, cert, key: string) =
  startWs(th, serveWsTorn, port, cert = cert, key = key)
proc startWsPingCounter*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsPingCounter, port)
proc startWsStreamEcho*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsStreamEcho, port)
proc startWsLastWords*(th: var Thread[WsSrv], port: var int, cert = "", key = "") =
  startWs(th, serveWsLastWords, port, cert = cert, key = key)
proc startWsEarly*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsEarly, port)
proc startWsHeaderFlood*(th: var Thread[WsSrv], port: var int) = startWs(th, serveWsHeaderFlood, port)

proc startWsBreak*(th: var Thread[WsSrv], port: var int, sawEof: var bool,
                   cert = "", key = "") =
  var ready = false
  createThread(th, serveWsBreak, WsSrv(ready: addr ready, portOut: addr port,
                                       sawEof: addr sawEof, cert: cert, key: key))
  while not ready: sleep(1)

proc startWsBurst*(th: var Thread[WsSrv], port: var int, sent: var SharedText,
                   cert = "", key = "") =
  var ready = false
  createThread(th, serveWsBurst, WsSrv(ready: addr ready, portOut: addr port,
                                       closeBody: addr sent, cert: cert, key: key))
  while not ready: sleep(1)

proc opcodes*(sent: string): seq[Opcode] =
  ## Of the frames that a client has sent.
  var dec: WsDecoder
  dec.feed(sent)
  var f: Frame
  while dec.next(f): result.add f.opcode

proc startWsCodelessClose*(th: var Thread[WsSrv], port: var int, echoBody: var SharedText) =
  ## The codeless-close server, plus the text it records the client's close echo
  ## into (see serveWsCodelessClose).
  var ready = false
  createThread(th, serveWsCodelessClose,
               WsSrv(ready: addr ready, portOut: addr port, echoBody: addr echoBody))
  while not ready: sleep(1)

proc startWsMisbehave*(th: var Thread[WsSrv], port: var int, sawEof: var bool) =
  ## The misbehaving server, plus the teardown flag it reports (see serveWsMisbehave).
  var ready = false
  createThread(th, serveWsMisbehave,
               WsSrv(ready: addr ready, portOut: addr port, sawEof: addr sawEof))
  while not ready: sleep(1)

proc startWsMisbehaveClose*(th: var Thread[WsSrv], port: var int, sawEof: var bool,
                            closeBody: var SharedText) =
  ## The misbehaving server, reporting both the teardown flag and the payload of the
  ## close frame the client answered with, so a test can tell a 1002 protocol-error
  ## close from an echo of the peer's own bad frame.
  var ready = false
  createThread(th, serveWsMisbehave,
               WsSrv(ready: addr ready, portOut: addr port, sawEof: addr sawEof,
                     closeBody: addr closeBody))
  while not ready: sleep(1)

proc startWsProtocol*(th: var Thread[WsSrv], port: var int, after: var SharedText) =
  ## The subprotocol server, plus the bytes the client sent after the handshake.
  var ready = false
  createThread(th, serveWsProtocol,
               WsSrv(ready: addr ready, portOut: addr port, closeBody: addr after))
  while not ready: sleep(1)
