## WebSocket (RFC 6455) over h1/h2/h3, plus message streaming.
## `include`d by navi.nim (the sync entry); shares its imports, the `Navi`
## type, and the pooled-transport engine. Not a standalone module.

# --- WebSocket (RFC 6455) ---

type
  WebSocket* = WebSocketRef  # an alias for the sake of `reset` and `Table.del`: see streamguard
  WsKind = enum wkH1, wkH2, wkH3
  WsH2 = ref object
    ## Blocking driver for a WebSocket-over-h2 tunnel (RFC 8441 Extended CONNECT).
    ## Owns a dedicated h2 connection whose single CONNECT stream carries the WS
    ## frames as DATA. Full duplex over one blocking socket: a read services inbound
    ## DATA and, while sending, drains the peer's WINDOW_UPDATE / PING so a large
    ## send cannot deadlock. The sans-io `feed` auto-answers PING/SETTINGS and
    ## releases window-blocked DATA, so this driver only shuttles bytes.
    sock: Conn
    h2: H2Conn
    sid: uint32
    inbuf: string   ## inbound tunnel bytes read ahead of a `recv` (e.g. during a send);
                    ## bounded by the stream receive window, which `h2Recv` acks only
                    ## as the application consumes (the stream is in sink mode)
    eof: bool       ## the peer half-closed the tunnel (its stream ended or was reset)
    deaf: bool      ## a write failed. What the peer sent before it closed is still to be
                    ## read, so that ends only the writing
    heard: int      ## how often the socket has brought something, tunnel bytes or not
    stalled: ref CatchableError   ## a write that timed out, which ends the connection
  WsTransport = object
    ## The duplex byte channel under a sync WebSocket: an h1 Upgrade connection, an
    ## h2 Extended CONNECT tunnel (RFC 8441) over a dedicated h2 connection, or an h3
    ## Extended CONNECT tunnel (RFC 9220) driven by a background pump thread (the
    ## blocking API is unchanged; the thread just keeps QUIC's timers alive).
    case kind: WsKind
    of wkH1: conn: Conn
    of wkH2: h2c: WsH2
    of wkH3:
      # The sync h3 pump is a thread + queues, so it exists only in a
      # --threads:on build; without threads the h3 arm carries no state and
      # `websocketH3` raises before one can be constructed (#450).
      when defined(naviHttp3) and compileOption("threads"):
        pump: WsH3Pump
      else: discard
  WebSocketObj = object
    tr: WsTransport
    guard: StreamGuard        ## closes `tr` if the WebSocket is dropped
    dec: WsDecoder
    asmb: WsAssembler
    open: bool                ## the WS protocol is open (not yet closed/closing)
    closed: bool              ## the transport has been torn down (closeRaw ran); keeps
                              ## teardown idempotent
    headers*: Headers         ## of the server's handshake response; see `protocol`
    maxMessageBytes: int      ## cap on a reassembled message; 0 = unlimited
    keepAlive: int            ## ms between keepalive pings while receiving; 0 = off
    pingOutstanding: bool      ## a keepalive ping is awaiting any inbound byte
    readMs: int               ## `timeouts.read` at the open
    sendMs: int               ## `timeouts.total` at the open: the bound on one send
    over: bool                ## nothing more may be received: the caller has closed the
                              ## WebSocket, or its end has been reported
    streaming: bool           ## a `stream(writer)` block is open, its message unfinished
    partial: bool             ## the message that `stream()` began has not ended yet
    streamed: int             ## changes when `stream()` begins another and when a part of one
                              ## is skipped: a `WsReader` with an older number is over
    failure: ref CatchableError  ## what ended the WebSocket, if it was an error: raised
                              ## by every later receive
  WebSocketRef = ref WebSocketObj

include navi/private/ws_common

proc takeTunnel(w: WsH2) =
  ## Buffer the tunnel bytes that `feed` has brought, and note a half-close.
  let body = w.h2.takeBody(w.sid)         # drain before the eof check: a final DATA
  if body.len > 0: w.inbuf.add body       # frame can carry END_STREAM with its payload
  if w.h2.connError.len > 0 or w.h2.streamEnded(w.sid) or w.h2.streamReset(w.sid):
    w.eof = true

proc answer(w: WsH2, frames: string) =
  ## Send what the peer is owed: answers, room in a window, DATA it has made room for.
  if frames.len == 0 or w.deaf or w.stalled != nil: return
  try: w.sock.sendAll(frames)
  except TimeoutError as e:               # part of a frame may be out
    w.stalled = e
    raise
  except CatchableError: w.deaf = true

proc advance(w: WsH2, chunk: string) =
  ## Take in what the socket brought ("" at its end): `feed` answers PING /
  ## SETTINGS, replenishes flow-control windows, and releases any window-blocked
  ## outbound DATA (returned as bytes to write).
  inc w.heard
  if chunk.len == 0:
    w.eof = true
    return
  let toSend = w.h2.feed(chunk)
  w.takeTunnel()                          # which counts even if the peer takes no more
  w.answer(toSend)

proc pumpH2(w: WsH2) = w.advance(w.sock.recvSome())
  ## One blocking read, so callers stay in control.

proc h2Send(w: WsH2, data: string) =
  ## Emit `data` as tunnel DATA, pumping the socket for a WINDOW_UPDATE whenever the
  ## send window is exhausted, so a frame larger than the peer's window cannot
  ## deadlock. Inbound bytes read while waiting are buffered for the next `recv`. Raises
  ## if the tunnel ends before all of `data` is out: `conn` drops the rest then.
  template checkOpen =
    if w.eof or w.deaf or w.stalled != nil:
      raise newException(IOError, "navi: websocket h2 tunnel closed by peer")
  checkOpen()
  let goal = w.h2.bodySent(w.sid) + data.len       # (nothing is left of an earlier send)
  let first = w.h2.queueSend(w.sid, data)
  w.answer(first)
  while w.h2.bodySent(w.sid) < goal:
    checkOpen()
    w.pumpH2()
  if w.deaf: checkOpen()

proc takeInbuf(w: WsH2): string =
  ## What has arrived in the tunnel, "" for its end (the transport-EOF signal the frame
  ## reader expects). The tunnel stream is in sink mode, so its receive window is held
  ## until the bytes leave `inbuf` here: acking on consumption is what paces the peer
  ## (#407).
  let consumed = w.inbuf.len
  result = move(w.inbuf)
  w.inbuf = ""
  if consumed > 0 and not w.eof:
    # The bytes are out of the buffer already, so a timeout is for the next recv to raise.
    try: w.answer(w.h2.ackRecv(w.sid, consumed))   # a WINDOW_UPDATE now and then
    except TimeoutError: discard

proc checkStalled(w: WsH2) =
  if w.stalled != nil: raise w.stalled.again

proc h2Recv(w: WsH2): string =
  ## The next inbound tunnel chunk, or "" once the peer half-closes.
  while w.inbuf.len == 0 and not w.eof:
    w.checkStalled()
    w.pumpH2()
  w.takeInbuf()

proc h2RecvWithin(w: WsH2, ms: int): tuple[timedOut: bool, data: string] =
  ## `h2Recv` for `ms` at most. Other frames than the tunnel's DATA are taken in on the
  ## way (a PING, a SETTINGS): they tell nothing of the WebSocket.
  let ends = deadlineAfter(ms)
  while w.inbuf.len == 0 and not w.eof:
    w.checkStalled()
    let (timedOut, chunk) = w.sock.recvWithin(remainingMs(ends))
    if timedOut: return (true, "")
    w.advance(chunk)
  (false, w.takeInbuf())

proc h2Close(w: WsH2) =
  ## Half-close the tunnel (END_STREAM) best-effort, then close the socket. A
  ## WebSocket owns its dedicated h2 connection, so tearing down the socket ends it.
  try:
    if not (w.eof or w.deaf or w.stalled != nil) and not w.h2.streamDone(w.sid):
      let fin = w.h2.finishSend(w.sid)
      if fin.len > 0: w.sock.sendAll(fin)
  except CatchableError: discard
  try: w.sock.close()
  except CatchableError: discard

# The h3 arm of each transport dispatcher, with the -d:naviHttp3 (and pump
# thread) guard defined once per op instead of inline in every dispatcher below.
# Constructing a WsTransport of kind wkH3 already requires the h3 build and a
# --threads:on one, so the else branches are reached only on a misconfigured call.
const wsH3Available = defined(naviHttp3) and compileOption("threads")
const wsH3Unavailable = "navi: h3 WebSocket without -d:naviHttp3 and --threads:on"
proc h3Send(ws: WebSocket, data: string, control: bool) =
  when wsH3Available: wsSend(ws.tr.pump, data, control, ws.sendMs)
  else: raise newException(ValueError, wsH3Unavailable)
proc h3Recv(ws: WebSocket): string =
  when wsH3Available: wsRecv(ws.tr.pump)
  else: raise newException(ValueError, wsH3Unavailable)
proc h3RecvWithin(ws: WebSocket, ms: int): tuple[timedOut: bool, data: string] =
  ## (The pump queues what arrives in the tunnel and nothing else.)
  when wsH3Available:
    if wsDataWaiting(ws.tr.pump, ms): (false, wsRecv(ws.tr.pump)) else: (true, "")
  else: raise newException(ValueError, wsH3Unavailable)
proc h3Goodbye(tr: WsTransport) =
  when wsH3Available: wsGoodbye(tr.pump, 1000)
proc h3Close(tr: WsTransport) =
  when wsH3Available: wsClose(tr.pump)
  else: discard

proc closeTransport(tr: WsTransport) =
  case tr.kind
  of wkH1: tr.conn.close()
  of wkH2: h2Close(tr.h2c)
  of wkH3: h3Close(tr)

proc abort*(ws: WebSocket) =
  ## Drop the connection without a close frame, which the server sees as an abnormal
  ## closure (1006): for a caller whose own source of messages broke off. Idempotent.
  # Not even an h2 half-close: part of a frame may be out.
  ws.open = false
  ws.over = true
  if ws.closed: return
  ws.closed = true
  disarm(ws.guard)
  try:
    case ws.tr.kind
    of wkH1: ws.tr.conn.close()
    of wkH2: ws.tr.h2c.sock.close()
    of wkH3: h3Close(ws.tr)
  except CatchableError: discard

proc stalled(ws: WebSocket, e: ref CatchableError) =
  ## A write timed out, which ends the connection. If it was that of the caller's own
  ## close, there is nothing left to report.
  if ws.failure == nil and not ws.over: ws.failure = e
  ws.abort()

proc sendRaw(ws: WebSocket, data: string, control = false) =
  ## Write raw bytes to the transport (an encoded WS frame), within `sendMs` and
  ## without the peer stalling for the read limit. A send that times out ends the
  ## WebSocket. Over h3 a `control` frame is left to the pump thread, see `wsSend`.
  # Nothing may be written once the transport is closed: its descriptor may belong to
  # somebody else by now, and the TLS session and the h3 connection are freed.
  if ws.closed: raise newException(IOError, "navi: send on a closed WebSocket")
  template bounded(conn, body: untyped) =
    conn.armDeadline(ws.sendMs)
    try: body
    except TimeoutError as e:
      ws.stalled(e)
      raise
    conn.armDeadline(0)
  case ws.tr.kind
  of wkH1: bounded(ws.tr.conn, ws.tr.conn.sendAll(data))
  of wkH2: bounded(ws.tr.h2c.sock, h2Send(ws.tr.h2c, data))
  of wkH3:
    try: h3Send(ws, data, control)
    except TimeoutError as e:
      ws.stalled(e)
      raise

proc sendControl(ws: WebSocket, opcode: Opcode, payload: string) =
  ## Send a ping or pong. A failure is left to the read side: the peer may have gone, and
  ## the frames that arrived before that must still reach the caller. Not a timeout: that
  ## one has ended the WebSocket.
  try: ws.sendRaw(encodeFrame(opcode, payload), control = true)
  except TimeoutError: raise
  except CatchableError: discard

proc recvRaw(ws: WebSocket): string =
  ## Block for the next inbound chunk ("" on EOF / peer half-close).
  case ws.tr.kind
  of wkH1: ws.tr.conn.recvSome()
  of wkH2: h2Recv(ws.tr.h2c)
  of wkH3: h3Recv(ws)

proc recvWithinRaw(ws: WebSocket, ms: int): tuple[timedOut: bool, data: string] =
  ## `recvRaw` for `ms` at most. That the socket is readable is not enough: what there is
  ## to read may be a part of a TLS record or an h2 frame without data.
  case ws.tr.kind
  of wkH1: ws.tr.conn.recvWithin(ms)
  of wkH2: h2RecvWithin(ws.tr.h2c, ms)
  of wkH3: h3RecvWithin(ws, ms)

proc closeRaw(ws: WebSocket) =
  ## Tear down the transport exactly once (h3: stop the pump, then free
  ## the connection). Idempotent, so every close path -- explicit close, a peer-close
  ## EOF, and the streaming error handlers -- can call it freely without a double
  ## free.
  if ws.closed: return
  ws.closed = true
  disarm(ws.guard)
  if ws.tr.kind == wkH3: h3Goodbye(ws.tr)     # the close frame may still wait for room
  closeTransport(ws.tr)

proc transportGuard(tr: WsTransport): StreamGuard =
  ## Backstop: a WebSocket dropped without close() still releases its transport. For
  ## h3 that means ending the pump and freeing the connection + shared state
  ## (a raw pointer the GC will not reclaim).
  newStreamGuard(proc() {.gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      try:
        # (No h2 half-close: with `--mm:refc` a destructor must not allocate.)
        if tr.kind == wkH2: tr.h2c.sock.close()
        else: closeTransport(tr)
      except Exception: discard)

proc websocketH1(client: Navi, u: Url, headers: Headers,
                 maxMessageBytes, keepAlive: int): WebSocket =
  ## WebSocket over an HTTP/1.1 Upgrade (RFC 6455): the universal transport.
  var conn = connect(u.host, u.port, u.isTls, client.config.tls,
                     tunnelProxy(client.config, u), @[],
                     client.config.connectMs, client.config.readMs, client.config.streamMs)
  # Close the connection unless the handshake completes -- a send/recv error mid
  # handshake would otherwise leak the socket (and its SSL_CTX for wss).
  var handshakeOk = false
  defer:
    if not handshakeOk:
      try: conn.close()
      except CatchableError: discard
  let key = genKey()
  conn.sendAll(upgradeRequest(u, key, headers))
  # Read the 101 head through the shared `finalHeadEnd`: it resumes the blank-line
  # search where the last read stopped (a `notin` per read re-scanned the whole
  # buffer, quadratic in head size) and caps an unterminated head at
  # maxHeaderListBytes, so an origin that answers with endless non-CRLF bytes raises
  # instead of growing this buffer until the process dies (#406). It passes over a 100 or
  # a 103.
  var buf = ""
  var start, scanned = 0
  var headEnd = finalHeadEnd(buf, start, scanned)
  while headEnd < 0:
    let chunk = conn.recvSome()
    if chunk.len == 0:
      raise newException(IOError, "navi: websocket handshake closed by peer")
    buf.add chunk
    headEnd = finalHeadEnd(buf, start, scanned)
  headEnd += 4
  let head = buf[start ..< headEnd]
  let answer = parseHandshake(head)
  client.keepCookies(u, answer.headers)
  if not validate101(answer, key):
    raise rejected(answer.status, answer.headers, "websocket upgrade rejected: " &
      head.splitLines[0])
  checkNegotiated(headers, answer.status, answer.headers)
  rearm(conn, client.config.readMs)     # `total` was for the open (see `sendRaw`)
  result = WebSocket(tr: WsTransport(kind: wkH1, conn: conn), open: true,
                     readMs: client.config.readMs,
                     sendMs: client.config.totalMs, headers: answer.headers,
                     maxMessageBytes: maxMessageBytes, keepAlive: budgetMs(keepAlive))
  if buf.len > headEnd:                 # server frames already buffered
    result.dec.feed(buf[headEnd .. ^1])
  result.guard = transportGuard(result.tr)
  handshakeOk = true

proc websocketH2(client: Navi, u: Url, headers: Headers,
                 maxMessageBytes, keepAlive: int): WebSocket =
  ## WebSocket over HTTP/2 Extended CONNECT (RFC 8441). Dials a dedicated h2
  ## connection (ALPN "h2"), confirms the peer advertised ENABLE_CONNECT_PROTOCOL,
  ## opens a CONNECT `:protocol=websocket` stream, and tunnels frames as DATA. No
  ## Sec-WebSocket-Key/Accept over h2; any 2xx `:status` accepts the tunnel. The
  ## connection is dedicated to this WebSocket (not pooled), so the single blocking
  ## socket drives one full-duplex stream without contending with other requests.
  client.config.checkH2Windows()
  var conn = connect(u.host, u.port, u.isTls, client.config.tls,
                     tunnelProxy(client.config, u), @["h2", "http/1.1"],
                     client.config.connectMs, client.config.readMs, client.config.streamMs)
  var handshakeOk = false
  defer:
    if not handshakeOk:
      try: conn.close()
      except CatchableError: discard
  if conn.protocol != "h2":
    let got = if conn.protocol.len > 0: conn.protocol else: "http/1.1"
    raise newException(ProtocolError,
      "navi: WebSocket over h2 requested but the server negotiated " & got)
  # Cap 0, not `sharedConnCap`: the tunnel is not a response body, so
  # `maxResponseBytes` must not bound it (#470). Every DATA frame on the CONNECT
  # stream counts toward the h2 body total, so a capped connection would RST the
  # tunnel once it had carried that many frame bytes in all. This connection is
  # dedicated to the tunnel, and `maxMessageBytes` is the WebSocket's size bound, as
  # on the h1 and h3 legs.
  let h2 = initH2Conn(0, client.config.h2StreamWindow, client.config.h2ConnWindow)
  conn.sendAll(h2.preamble())
  # RFC 8441 forbids sending an Extended CONNECT before the peer's SETTINGS
  # (which carries ENABLE_CONNECT_PROTOCOL) has been seen. Read until that initial
  # SETTINGS lands -- a deterministic signal, not an idle guess -- then require the
  # capability, so an origin that does not support it fails fast and clearly.
  while not h2.sawPeerSettings:
    let chunk = conn.recvSome()
    if chunk.len == 0:
      raise newException(IOError, "navi: websocket h2 handshake closed by peer")
    let toSend = h2.feed(chunk)
    if toSend.len > 0: conn.sendAll(toSend)
    if h2.connError.len > 0 or h2.goneAway:   # fatal preface / early GOAWAY: fail fast,
      raise newException(ProtocolError,        # never spin on a dead-but-open connection
        "navi: websocket h2 handshake failed before the server's SETTINGS")
  if not h2.peerAllowsConnect:
    raise newException(ProtocolError,
      "navi: server does not support WebSocket over HTTP/2 " &
      "(no SETTINGS_ENABLE_CONNECT_PROTOCOL); use an h1 WebSocket")
  # One field policy for every Extended CONNECT (h2 and h3): wsExtraFields drops
  # the h1-only handshake fields and the hop-by-hop ones, and adds
  # sec-websocket-version. h2ConnectHeaderList then applies the h2 rules.
  let extra = initHeaders(wsExtraFields(headers))
  # No stream is opened beyond what the server allows, which may be none for now.
  while h2.maxConcurrentStreams < 1:
    let chunk = conn.recvSome()
    if chunk.len > 0:
      let toSend = h2.feed(chunk)
      if toSend.len > 0: conn.sendAll(toSend)
    if chunk.len == 0 or not h2.canReuse:
      raise newException(UnprocessedError, "navi: http/2 request not processed: " &
        "the connection was closing before it could be sent")
  # openTunnelStream gates the receive window (sink mode): without it `feed`
  # replenishes per DATA frame, so a peer flooding the tunnel while a send is blocked
  # on the send window grows `inbuf` without bound (#407). h2Recv acks what the
  # application consumes, which is what paces the peer.
  let sid = h2.openTunnelStream()
  conn.sendAll(h2.encodeRequestHead(sid, h2ConnectHeaderList(u, "websocket", extra)))
  while not h2.headersReady(sid):        # await the CONNECT response headers
    let chunk = conn.recvSome()
    if chunk.len == 0:
      raiseH2Terminal(h2Terminal(h2, sid))     # (as for any other request)
      break
    let toSend = h2.feed(chunk)
    if toSend.len > 0:                   # a refusal may be on its way all the same
      try: conn.sendAll(toSend)
      except TimeoutError:
        if not h2.headersReady(sid): raise
      except CatchableError: discard
    if h2.headersReady(sid): break       # a refusal may end the stream along with it
    if h2.streamDone(sid): raiseH2Terminal(h2Terminal(h2, sid))
  let answer = h2.respSnapshot(sid)
  client.keepCookies(u, initHeaders(answer.headers))
  if answer.status < 200 or answer.status >= 300:   # RFC 8441 5: any 2xx accepts
    raise rejected(answer.status, initHeaders(answer.headers),
      "WebSocket over h2 rejected with :status " & $answer.status)
  checkNegotiated(headers, answer.status, initHeaders(answer.headers))
  rearm(conn, client.config.readMs)      # `total` was for the open (see `sendRaw`)
  let w = WsH2(sock: conn, h2: h2, sid: sid)
  w.takeTunnel()                         # what came along with the 2xx, its end included
  result = WebSocket(tr: WsTransport(kind: wkH2, h2c: w), open: true,
                     readMs: client.config.readMs,
                     sendMs: client.config.totalMs,
                     headers: initHeaders(answer.headers),
                     maxMessageBytes: maxMessageBytes, keepAlive: budgetMs(keepAlive))
  result.guard = transportGuard(result.tr)
  handshakeOk = true

when defined(naviHttp3):
  proc websocketH3(client: Navi, u: Url, headers: Headers,
                   maxMessageBytes, keepAlive: int): WebSocket =
    ## WebSocket over HTTP/3 Extended CONNECT (RFC 9220). The connection is driven
    ## by a background pump thread so QUIC's timers stay alive between the blocking
    ## send/receive calls; the sync API is unchanged. Needs `--threads:on` (the
    ## default on navi's supported Nim), else it raises so the caller isn't surprised.
    if not client.config.allowsH3(u):
      # QUIC cannot go through the proxy, and going around it is not navi's call (#483).
      raise newException(ProtocolError,
        "navi: a WebSocket over h3 cannot use the configured proxy or Unix socket; " &
        "allow H1 or H2 in config.http")
    when not compileOption("threads"):
      raise newException(ProtocolError,
        "navi: sync WebSocket over h3 needs a --threads:on build (its connection is " &
        "kept alive by a background pump thread); or use navi/asyncdispatch")
    else:
      let (pump, status, fields) = openWsH3(u.host, u.port, u.host, client.config.tls,
                                    u.requestTarget,
                                    wsExtraFields(headers), client.config.connectMs,
                                    client.config.readMs, client.config.streamMs,
                                    u.authority)
      client.keepCookies(u, initHeaders(fields))
      try:
        if status < 200 or status >= 300:  # RFC 9220 / 8441 5: any 2xx accepts it
          raise rejected(status, initHeaders(fields),
            "WebSocket over h3 rejected with :status " & $status)
        checkNegotiated(headers, status, initHeaders(fields))
      except CatchableError:
        wsClose(pump)
        raise
      result = WebSocket(tr: WsTransport(kind: wkH3, pump: pump), open: true,
                         readMs: client.config.readMs,
                         sendMs: client.config.totalMs, headers: initHeaders(fields),
                         maxMessageBytes: maxMessageBytes, keepAlive: budgetMs(keepAlive))
      result.guard = transportGuard(result.tr)

proc websocket*(client: Navi, url: string, headers = initHeaders(),
                maxMessageBytes = 0, keepAlive = 0): WebSocket =
  ## Open a WebSocket connection. Accepts `ws://` / `wss://` (or http/https);
  ## `wss` uses TLS. The transport follows `config.http`: an HTTP/1.1 Upgrade
  ## (RFC 6455) whenever H1 is allowed (the universal path); to tunnel over Extended
  ## CONNECT instead, exclude H1 -- `config.http = {H2}` for h2 (RFC 8441) or `{H3}`
  ## for h3 (RFC 9220, needs `-d:naviHttp3`); both require `wss`. Use `send`,
  ## `receive`, and `close`.
  ##
  ## The handshake carries `config.headers`, `config.auth` and the client's cookies, as a
  ## request to the same URL would, and `headers`, which win over those. The cookies that
  ## the answer sets are kept. Middleware does not apply.
  ##
  ## `maxMessageBytes` caps a reassembled message: as soon as a frame's header goes past it
  ## `receive` closes with 1009 and raises `WsMessageTooLarge`. Set it for untrusted
  ## servers, since a peer can otherwise grow one message without bound via continuation
  ## frames: with 0 only a single frame is limited, to 64 MiB. `stream()` has no limit.
  ##
  ## `config.timeouts.total` and `timeouts.attempt` bound the open, whichever is shorter,
  ## and `total` then each send; `timeouts.read` bounds a `receive` with nothing arriving
  ## and a send the peer takes nothing of. A send that times out raises `TimeoutError` and
  ## ends the WebSocket.
  ##
  ## `keepAlive` (ms, 0 = off) sends a ping after that long with no data *while a
  ## `receive` is in progress*, and raises `TimeoutError` (closing the connection) if
  ## another interval passes with still nothing back -- so a dead peer is detected
  ## instead of blocking forever.
  client.reapIdle()
  let httpset = client.config.http
  # ws:// -> http://, wss:// -> https:// (#435)
  let u = parseWsUrl($join(client.config.prefixUrl, url))
  let headers = client.handshakeHeaders(u, headers)
  if httpset.card == 0 or H1 in httpset:             # h1 is the universal ws transport
    return client.websocketH1(u, headers, maxMessageBytes, keepAlive)
  elif H2 in httpset and u.isTls:                    # opt-in h2 (RFC 8441): config.http = {H2}
    return client.websocketH2(u, headers, maxMessageBytes, keepAlive)
  elif H3 in httpset and u.isTls:                    # opt-in h3 (RFC 9220): config.http = {H3}
    when defined(naviHttp3):
      return client.websocketH3(u, headers, maxMessageBytes, keepAlive)
    else:
      raise newException(ProtocolError,
        "navi: sync WebSocket over h3 requires a -d:naviHttp3 build")
  else:
    raise newException(ProtocolError,
      "navi: config.http " & $httpset & " permits no usable WebSocket transport on " &
      "the sync client (h2/h3 need TLS; h3 also needs {H3} + -d:naviHttp3)")

proc send*(ws: WebSocket, data: string, binary = false) =
  ## Send a text (default) or binary message. Client frames are masked. Raises
  ## `IOError` once the WebSocket is closed (or closing), rather than writing into
  ## a torn-down transport and failing with whatever the socket layer says, and
  ## `WsBusyError` inside a `stream(writer)` block, whose message is not finished. Text must
  ## be UTF-8, or it raises `ValueError`.
  if not ws.open: raise newException(IOError, "navi: send on a closed WebSocket")
  ws.checkNoWriter()
  if not binary: checkText(data)
  ws.sendRaw(encodeFrame(if binary: opBinary else: opText, data))

proc ping*(ws: WebSocket, data = "") =
  ## Send a ping. Raises `IOError` on a closed WebSocket (see `send`).
  if not ws.open: raise newException(IOError, "navi: ping on a closed WebSocket")
  if data.len > 125: raise newException(ValueError, "navi: WebSocket ping over 125 bytes")
  ws.sendRaw(encodeFrame(opPing, data), control = true)

proc peerBusy(ws: WebSocket, last: var int): bool =
  ## Whether the peer is still taking what was sent, so that a ping cannot have been
  ## answered yet.
  case ws.tr.kind
  of wkH1: ws.tr.conn.peerBusy(last)
  of wkH2: ws.tr.h2c.sock.peerBusy(last)
  of wkH3:
    when wsH3Available: wsPeerBusy(ws.tr.pump, last)
    else: false

proc kaRecv(ws: WebSocket): string =
  ## One read chunk. With keepalive off, a plain (blocking) read. With it on, wait for
  ## data in steps: on an idle interval send a ping, and on a second idle interval with a
  ## ping already outstanding, declare the peer dead. `timeouts.read` runs meanwhile.
  if ws.keepAlive <= 0: return ws.recvRaw()
  let onSocket = ws.tr.kind != wkH3
  template sock(): Conn = (if ws.tr.kind == wkH1: ws.tr.conn else: ws.tr.h2c.sock)
  template heard(): int = (if ws.tr.kind == wkH2: ws.tr.h2c.heard else: 0)
  var limit: ReadLimit
  var ends: MonoTime                       # h3
  template restart() =
    if onSocket: limit = sock.readLimit else: ends = deadlineAfter(ws.readMs)
  template limitMs(): int =
    if onSocket: limit.waitMs else: max(remainingMs(ends), 1)
  template expired(): bool =
    if onSocket: sock.readExpired(limit) else: remainingMs(ends) <= 0
  if ws.readMs > 0: restart()
  var taken = low(int)
  discard ws.peerBusy(taken)
  var ping = deadlineAfter(ws.keepAlive)
  while true:
    let before = heard
    let (timedOut, chunk) = ws.recvWithinRaw(
      min(max(remainingMs(ping), 1), if ws.readMs > 0: limitMs() else: high(int32).int))
    if not timedOut:
      ws.pingOutstanding = false          # any inbound byte proves liveness
      return chunk
    if ws.readMs > 0:
      if heard != before: restart()       # without a keepalive any h2 frame renews it too
      elif expired(): raise newException(TimeoutError, readTimeoutMsg(ws.readMs))
    if remainingMs(ping) > 0: continue
    ping = deadlineAfter(ws.keepAlive)
    case ws.pingOutstanding.quietInterval(ws.peerBusy(taken))
    of qsWait: discard                     # the ping, or its answer, has to wait
    of qsPing: ws.sendControl(opPing, "")
    of qsDead:                             # pinged last interval, still nothing back
      ws.failure = newException(TimeoutError, "navi: websocket keepalive timed out")
      ws.abort()
      raise ws.failure

proc nextData(ws: WebSocket): bool =
  ## Give the decoder what arrives next. At the end of the transport this is false, and
  ## the connection is dropped now, so that it is not leaked when the caller's `close`
  ## no-ops. So it is on an error, which every later call raises as well. Only
  ## `timeouts.read` leaves everything as it was.
  var chunk: string
  try: chunk = ws.kaRecv()
  except CatchableError as e:
    if ws.failure == nil and
       (not (e of TimeoutError) or
        (ws.tr.kind == wkH2 and ws.tr.h2c.stalled != nil)): ws.failure = e
    if ws.failure != nil: ws.abort()
    raise
  if chunk.len > 0:
    ws.dec.feed(chunk)
    return true
  ws.over = true
  ws.open = false
  ws.closeRaw()
  false

proc failClose(ws: WebSocket, e: ref CatchableError) =
  ## Fail the connection after the protocol error `e` (RFC 6455 7.1.7): tell the peer why
  ## (best effort), then tear the transport down. Idempotent, and it never raises
  ## over the error that triggered it, so a caller can `raise` straight after. Nothing
  ## that was read after the error is of any use, so a later receive gets `e` again.
  if ws.failure == nil: ws.failure = e
  ws.dec = default(WsDecoder)
  ws.asmb = default(WsAssembler)
  if ws.open:
    ws.open = false
    try: ws.sendRaw(encodeFrame(opClose, closePayload(closeCodeFor(e))), control = true)
    except CatchableError: discard
  try: ws.closeRaw()
  except CatchableError: discard

proc receive*(ws: WebSocket): WsMessage =
  ## Block until a full message arrives, answering pings and reassembling
  ## fragments. A close returns `wmClose` (and the connection is then closed). A
  ## protocol error from the peer fails the connection (close 1002, or 1007 for text that
  ## is not UTF-8) and raises.
  ##
  ## An error that ended the connection is raised by every later call too, and a
  ## `receive` after a close raises `IOError`. `timeouts.read` does not end it: `receive`
  ## can be called again after that `TimeoutError`, and nothing is lost.
  while true:
    var f: Frame
    var got = false
    while not got:
      ws.checkReceivable()
      # A malformed frame header (RSV set, reserved opcode, oversized control
      # frame, bad length, a mask) is a protocol error like any other: fail the connection
      # instead of leaving the transport open with a desynced decoder.
      try:
        got = ws.nextFrame(f)
        while got and ws.skipped(f): got = ws.nextFrame(f)
      except CatchableError as e:                # (or one that is too large)
        ws.failClose(e)
        raise
      if got: break
      if not ws.nextData():
        # RFC 6455 7.4.1: a transport that ends without a close frame is 1006, a
        # code that only ever surfaces locally. The streaming path reports the
        # same, so an abrupt EOF looks identical whichever way you read.
        return WsMessage(kind: wmClose, closeCode: closeAbnormal)
    var o: WsOutcome
    try:
      # `move`: `offer` takes the frame as a sink and carries its payload into the
      # delivered message, so the message is never copied on the way out (#411).
      # `f` is refilled wholesale by the next `dec.next(f)`.
      o = ws.asmb.offer(move(f))
    except CatchableError as e:
      # A protocol error (a bad close body or code, invalid UTF-8, broken
      # fragmentation): tell the peer why and tear the transport down, else it leaks and
      # the assembler stays desynced for the next receive.
      ws.failClose(e)
      raise
    case o.reply
    of wrPong:
      ws.sendControl(opPong, o.replyPayload)
    of wrCloseEcho:
      ws.over = true
      if ws.open:
        try: ws.sendRaw(encodeFrame(opClose, o.replyPayload), control = true)
        except CatchableError: discard
        ws.open = false
        ws.closeRaw()
    of wrNone: discard
    if o.ready: return o.message

proc close*(ws: WebSocket, code = closeNormal, reason = "") =
  ## Send a close frame (if still open) and tear the transport down. Idempotent: safe
  ## to call after a peer-close, which already set open=false and tore down -- the
  ## transport teardown still runs (once) so an already-closed h3 pump is not leaked.
  ##
  ## `code` must be one that may appear on the wire (1000 to 1003, 1007 to 1014, 3000 to
  ## 4999) and `reason` UTF-8 of up to 123 bytes. Anything else raises `ValueError`, but
  ## only while a close frame would actually be sent. Once the socket is closed there is
  ## nothing to send, so mirroring a code `receive` reported (`ws.close(m.closeCode)`,
  ## which is 1005 or 1006 after a codeless close or an abrupt EOF) is a safe no-op.
  if ws.open:
    checkClose(code, reason)
    ws.open = false
    ws.over = true
    try: ws.sendRaw(encodeFrame(opClose, closePayload(code, reason)), control = true)
    except CatchableError: discard
  ws.over = true
  ws.closeRaw()

# --- WebSocket streaming (a large message, one frame at a time) ---

proc readDataFrame(ws: WebSocket, r: WsReader = nil): tuple[f: Frame, eof: bool] =
  ## The next non-control frame (data / continuation / close), or a piece of a large one,
  ## answering pings along the way; keepalive applies (via `nextData`). It is for `r`, or
  ## the first of a new message. A transport EOF
  ## yields a synthetic close frame with `eof` set, which the close paths report as 1006
  ## without validating or echoing it (it never came from the peer).
  while true:
    var f: Frame
    var got = false
    while not got:
      ws.checkReceivable()
      try:                                     # a malformed frame fails the
        got = ws.dec.nextPiece(f)              # connection (see receive)
        while got and r == nil and ws.skipped(f): got = ws.dec.nextPiece(f)
      except CatchableError as e:
        ws.failClose(e)
        raise
      if got: break
      if not ws.nextData():
        # 1006 in the synthetic frame, so the reader reports the same code as
        # `receive` does for a bodiless EOF. The `eof` flag keeps it out of the
        # peer-close checks: it is neither validated nor echoed back (and the
        # close handlers only send while `open`, which EOF just cleared).
        return (Frame(fin: true, opcode: opClose, payload: closePayload(closeAbnormal)), true)
    case f.opcode
    of opPing: ws.sendControl(opPong, f.payload); continue
    of opPong: continue
    else: return (f, false)

proc closeOnFrame(ws: WebSocket, f: Frame) =
  ## Echo a peer close and drop the transport (used when a close interrupts a stream).
  ## After an EOF there is nothing left to do of either.
  ws.over = true
  if ws.open:
    try: ws.sendRaw(encodeFrame(opClose, f.payload), control = true)
    except CatchableError: discard
    ws.open = false
    ws.closeRaw()

proc peerCloseCode(ws: WebSocket, f: Frame, eof: bool): uint16 =
  ## The code of the close `f` that ended a streamed read. The synthetic one of an EOF
  ## is 1006, with nothing to validate. A real close frame is
  ## checked exactly as `receive` does (`parseClose`): a 1-byte body, a code that
  ## must never appear on the wire, or a non-UTF-8 reason is a protocol error, so
  ## fail the connection and raise rather than echo the bad frame back.
  if eof: return closeAbnormal
  try: return parseClose(f).code
  except ValueError as e:
    ws.failClose(e)
    raise

proc openStreamReader(ws: WebSocket): WsReader =
  ## Impl of the no-arg `ws.stream()`; kept a proc so the public `stream` is a
  ## template (a proc + template overload would force early symbol resolution of the
  ## `stream(writer)` block's injected identifier).
  result = WsReader(ws: ws)
  var held: (WsMessageKind, string)
  if ws.asmb.handOver(held[0], held[1]):   # a `receive` that timed out has begun with it
    ws.begin(result, held[0], move(held[1]), done = false)
    return
  var (f, eof) = ws.readDataFrame()
  case f.opcode
  of opText, opBinary:
    ws.begin(result, (if f.opcode == opText: wmText else: wmBinary), move(f.payload), f.fin)
  of opClose:
    result.kind = wmClose
    result.done = true
    result.closeCode = ws.peerCloseCode(f, eof)
    ws.closeOnFrame(f)
  else:
    # A desync is a protocol error like any other: fail the connection (1002)
    # rather than leaving the transport open behind the raise (#284).
    let e = newException(IOError,
      "navi: WebSocket message started with a continuation frame")
    ws.failClose(e)
    raise e

proc checkTextUtf8(r: WsReader, chunk: string) =
  ## Validate a streamed text message's UTF-8 as it arrives (RFC 6455 8.1). The
  ## whole message is never buffered here, so each chunk is checked on arrival,
  ## with a code point split across frames carried into the next chunk and
  ## required to be complete once the message ends. A failure is a protocol
  ## error: fail the connection, then raise.
  if r.kind != wmText: return
  if not r.utf8.scanUtf8(chunk) or (r.done and r.utf8.midCodePoint):
    let e = invalidText()
    r.ws.failClose(e)
    raise e

proc readChunk*(r: WsReader): string =
  ## The next chunk of the streamed message (one frame's payload, or up to 64 KiB of a
  ## frame larger than that, as it arrives), or "" at its end. A message that a close cuts
  ## off raises an `IOError`, and `closeCode` is set then. An error is raised by every
  ## later call as well, except a `TimeoutError` of `timeouts.read`, after which it goes
  ## on. A reader can be left before the end: the next `receive` or `stream()` skips the rest
  ## of the message, and this raises an `IOError` then.
  ##
  ## Frames without a payload are skipped, since "" would tell of the end. The server may
  ## send nothing else for `timeouts.read` at most, or it could keep this going for good.
  if r.failed != nil: raise r.failed.again
  if r.done and not r.hasFirst: return ""
  try:
    r.ws.checkReceivable()
    if not r.done: r.checkCurrent()
    let ends = deadlineAfter(r.ws.readMs)
    while true:
      var chunk: string
      if r.hasFirst:
        r.hasFirst = false
        # Hand the buffered frame over instead of copying it: the reader kept a live
        # copy of the first frame for its whole lifetime otherwise (#411).
        chunk = move(r.first)
      else:
        var (f, eof) = r.ws.readDataFrame(r)
        case f.opcode
        of opContinuation:
          r.done = f.fin
          r.ws.partial = not f.fin
          chunk = move(f.payload)
        of opClose:
          r.cutOff(r.ws.peerCloseCode(f, eof))
          r.ws.closeOnFrame(f)
          raise r.failed
        else:
          let e = newException(IOError, "navi: expected a continuation frame mid-message")
          r.protocolFailed(e)
          r.ws.failClose(e)         # tear down, don't just raise (#284)
          raise e
      r.checkTextUtf8(chunk)
      if chunk.len > 0 or r.done: return chunk
      if r.ws.readMs > 0 and remainingMs(ends) <= 0:
        raise newException(TimeoutError, readTimeoutMsg(r.ws.readMs))
  except CatchableError as e:
    if r.ws.failure != nil: r.failed = r.ws.failure
    # A masked or otherwise malformed frame, or bad UTF-8.
    if e of ValueError: r.protocolFailed(e)
    raise

proc leaveMessage(ws: WebSocket) =
  ## Close the connection in the middle of a message, which cannot be completed.
  ws.open = false
  ws.over = true
  try: ws.closeRaw()
  except CatchableError: discard

proc drain*(r: WsReader, sink: BodySink) =
  ## Deliver the message's chunks to `sink`, leaving the WebSocket ready for the next
  ## message. On a sink error the connection is closed (a half-read message cannot be
  ## resumed) and the error re-raised. Prefer the `each` template.
  releasingDefects:
    try:
      while true:
        let chunk = r.readChunk()
        if chunk.len == 0: break
        holdingDefects: sink(chunk)
    except CatchableError:
      if r.id == r.ws.streamed: r.ws.leaveMessage()   # (else another message is under way)
      raise

template each*(r: WsReader; chunk, body: untyped): untyped =
  ## Run `body` for each chunk of the streamed message, with `chunk` bound to it.
  ## Like `StreamResponse.each`, `body` runs as a proc, so `break`/`continue`/`return`
  ## cannot escape it; raise to stop early (which closes the connection).
  r.drain(proc(chunk: string) {.raises: [CatchableError].} = body)

proc write*(w: WsWriter, data: string) =
  ## Append a fragment to the message being streamed out. Text must be UTF-8 (else
  ## `ValueError`), though a write may end in the middle of a code point. Raises `IOError`
  ## once the WebSocket is closed (or closing), like `send`, rather than writing a fragment
  ## into a torn-down transport and failing with whatever the socket layer says.
  if not w.ws.open: raise newException(IOError, "navi: write on a closed WebSocket")
  if w.done: raise newException(IOError, "navi: write after the end of the message")
  w.ws.sendRaw(w.message.fragment(data))

proc leaveMessage(w: WsWriter) =
  w.done = true
  w.ws.leaveMessage()

proc finishWrite(w: WsWriter) =
  ## Send the terminating fin frame (an empty continuation, or an empty text/binary
  ## frame for a message with no `write`s), unless the block has failed. Raises `IOError`
  ## on a closed WebSocket (see `write`).
  ##
  ## Not after a `return` or a `break` in the block, like the async clients, which cannot.
  ## The connection is closed all the same, and a later `receive` raises the error.
  if w.done: return
  w.done = true
  try:
    if not w.ws.open: raise newException(IOError, "navi: write on a closed WebSocket")
    w.ws.sendRaw(w.message.last)
    w.ws.streaming = false
  except CatchableError as e:
    if w.whole:
      w.leaveMessage()
      raise
    if not w.ws.over and w.ws.failure == nil: w.ws.failure = e
    w.leaveMessage()

template stream*(ws: WebSocket): WsReader =
  ## Begin receiving the next message as a stream of chunks (one per frame, or several of
  ## at most 64 KiB for a larger frame) instead of buffering the whole thing. `kind` is set
  ## from the first frame. Consume the returned reader with `each` or `readChunk`. No size
  ## limit applies, `maxMessageBytes` included -- you bound your own sink.
  openStreamReader(ws)

template streamOut(ws: WebSocket; writer: untyped; isBinary: bool; body: untyped) =
  ## Shared body of `stream`/`streamBinary` (called internally, so the block-syntax
  ## last-arg rule doesn't apply and the `isBinary` middle param is fine here).
  block:
    let writer {.inject.} = openWriter(ws, isBinary)
    try:
      if writer != nil: body       # (without the `if`, a `return` in it gives a warning)
      writer.bodyDone()
    except CatchableError:
      writer.leaveMessage()
      raise
    except Defect:
      writer.abandon()
      raise
    finally: writer.finishWrite()      # also when `body` leaves by `return` or `break`

template stream*(ws: WebSocket; writer, body: untyped): untyped =
  ## Send the next message as a stream of text fragments: `write` each chunk inside
  ## the block, and the final (fin) frame is sent automatically on block exit. On an
  ## exception the partial message cannot be completed, so the connection is closed.
  ##   ws.stream(writer):
  ##     for chunk in chunks: writer.write(chunk)
  streamOut(ws, writer, false, body)

template streamBinary*(ws: WebSocket; writer, body: untyped): untyped =
  ## Like `stream(writer)`, but the message is binary.
  streamOut(ws, writer, true, body)
