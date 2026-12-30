## WebSocket (RFC 6455) over h1/h2/h3 for the async backends.
## `include`d (transitively, via impl_common) by the asyncdispatch and chronos
## backends; shares their imports, the `Navi`/`Conn`/`H2Mux` types, and `await`.
## Not a standalone module.

# --- WebSocket (RFC 6455) ---

export ws.WsMessage, ws.WsMessageKind, ws.closeNormal, ws.closeGoingAway,
       ws.closeProtocolError, ws.closeInvalidPayload, ws.closeMessageTooBig,
       ws.closeNoStatus, ws.closeAbnormal, ws.WsMessageTooLarge, ws.WsHandshakeError

type
  WsKind = enum wkH1, wkH2, wkH3
  WsTransport = object
    ## The duplex byte channel under a WebSocket: an h1 Upgrade connection, an h2
    ## Extended CONNECT tunnel stream (RFC 8441), or an h3 Extended CONNECT tunnel
    ## stream (RFC 9220). The frame codec is identical on top of any of them; only
    ## sendRaw/recvRaw/closeRaw differ.
    case kind: WsKind
    of wkH1: conn: Conn
    of wkH2:
      mux: H2Mux
      stream: H2Stream
    of wkH3:
      when defined(naviHttp3):     # the h3 (QUIC) transport type is opt-in
        qc: QuicConn
        h3sid: int64
        readMs: int                ## `timeouts.read`, which the others leave to `Conn`
  WsLink = ref object
    ## What a WebSocket shares with the task that writes its pings and pongs. The task
    ## must not know the WebSocket itself: that one could then not be dropped while the
    ## peer takes nothing.
    tr: WsTransport
    sendMs: int               ## `timeouts.total` at the open: the bound on one send
    open: bool                ## the WS protocol is open (not yet closed/closing)
    pong: string              ## what the peer's latest ping carried
    pongDue, pingDue: bool    ## control frames that have still to be written
    writing: bool             ## the task is at work
    failure: ref CatchableError  ## why the task gave the connection up
  WebSocket* = ref object
    link: WsLink
    guard: StreamGuard        ## closes the transport if the WebSocket is dropped
    dec: WsDecoder
    asmb: WsAssembler
    closed: bool              ## the transport has been torn down (closeRaw ran); keeps
                              ## teardown idempotent (h2/h3 own a dedicated connection)
    headers*: Headers         ## of the server's handshake response; see `protocol`
    maxMessageBytes: int      ## cap on a reassembled message; 0 = unlimited
    readMs: int               ## `timeouts.read` at the open
    keepAlive: int            ## ms between keepalive pings while receiving; 0 = off
    pingOutstanding: bool      ## a keepalive ping is awaiting any inbound byte
    reading: Future[string]   ## the read under way. It is kept until its result is
                              ## taken, so neither a keepalive interval nor a cancelled
                              ## `receive` loses what it brings
    waiting: Future[bool]     ## see `arrives`
    eof: bool                 ## the transport ended without a close frame
    over: bool                ## nothing more may be received: the caller has closed the
                              ## WebSocket, or its end has been reported
    streaming: bool           ## a `stream(writer)` block is open, its message unfinished
    failure: ref CatchableError  ## what ended the WebSocket, if it was an error: raised
                              ## by every later receive

proc tr(ws: WebSocket): WsTransport {.inline.} = ws.link.tr
proc open(ws: WebSocket): bool {.inline.} = ws.link.open
proc `open=`(ws: WebSocket, open: bool) {.inline.} = ws.link.open = open

proc newWebSocket(client: Navi, tr: WsTransport, guard: StreamGuard, headers: Headers,
                  maxMessageBytes, keepAlive: int): WebSocket =
  WebSocket(link: WsLink(tr: tr, sendMs: client.config.totalMs, open: true),
            guard: guard, headers: headers, maxMessageBytes: maxMessageBytes,
            readMs: client.config.readMs, keepAlive: min(keepAlive, maxBudgetMs))

proc takenBytes(tr: WsTransport): int =
  ## What the peer has taken so far.
  case tr.kind
  of wkH1: tr.conn.takenBytes
  of wkH2: tr.mux.takenBytes
  of wkH3:
    when defined(naviHttp3): tr.qc.tunnelWritten(tr.h3sid).int
    else: 0

when defined(naviHttp3):
  proc h3Send(tr: WsTransport, data: string, control: bool) {.async.} =
    ## One write, which ends once the peer has taken nothing for `timeouts.read`.
    let sending = tr.qc.tunnelSend(tr.h3sid, data, control)
    if tr.readMs > 0:
      var taken = tr.takenBytes
      try:
        while not await sending.settlesWithin(tr.readMs):
          let now = tr.takenBytes
          if now <= taken:
            raise newException(TimeoutError, writeTimeoutMsg(tr.readMs))
          taken = now
      finally: dropTask(sending)
    await sending

proc writeFrame(tr: WsTransport, data: string, control = false): Future[bool] {.async.} =
  ## The write of one frame. The result only gives `guard` a value to carry.
  case tr.kind
  of wkH1: await tr.conn.sendAll(data)
  of wkH2: await tr.mux.tunnelSend(tr.stream, data)
  of wkH3:
    when defined(naviHttp3): await tr.h3Send(data, control)
    else: raise newException(ValueError, "navi: h3 WebSocket without -d:naviHttp3")
  return true

proc cut(tr: WsTransport): Future[void] {.async.} =
  ## Drop the connection as it is. Not even an h2/h3 half-close, which would queue behind
  ## a write that is stuck.
  try:
    case tr.kind
    of wkH1: await tr.conn.close()
    of wkH2: await tr.mux.close()
    of wkH3:
      when defined(naviHttp3): await tr.qc.closeConn()
  except CatchableError: discard

proc forgetRead(ws: WebSocket) =
  ## Nobody may come back for the read under way any more, which ends with the transport.
  when declared(retireFailure):         # (asyncdispatch leaks an error that nobody sees)
    if ws.reading != nil: retireFailure(ws.reading)

proc abort*(ws: WebSocket): Future[void] {.async.} =
  ## Drop the connection without a close frame, which the server sees as an abnormal
  ## closure (1006): for a caller whose own source of messages broke off. Idempotent.
  ws.open = false
  ws.over = true
  if ws.closed: return
  ws.closed = true
  ws.forgetRead()
  disarm(ws.guard)
  await cut(ws.tr)

proc sendRaw(ws: WebSocket, data: string, control = false): Future[void] {.async.} =
  ## Write raw bytes to the underlying transport (an encoded WS frame), within
  ## `sendMs` and without the peer stalling for the read limit. A send that times out
  ## ends the WebSocket. Over h3 a `control` frame is left to the connection's reader,
  ## see `tunnelSend`.
  if ws.closed: raise newException(IOError, "navi: send on a closed WebSocket")
  try: discard await guard(ws.link.sendMs, writeFrame(ws.tr, data, control), nil)
  except TimeoutError as e:
    if ws.failure == nil and not ws.over: ws.failure = e   # (not that of our own close)
    await ws.abort()
    raise e

const goodbyeMs = 1000
  ## How long a goodbye waits for a peer that takes nothing.

proc goodbye(ws: WebSocket, last: Future[void]) {.async.} =
  ## Wait for `last`, the last thing this WebSocket writes. It queues behind a send that
  ## is still under way, and that one may never end: `close` has to, so a peer that takes
  ## nothing for `goodbyeMs` gets no goodbye. One that is only slow gets everything that
  ## was sent before.
  var taken = ws.tr.takenBytes
  try:
    while not await last.settlesWithin(goodbyeMs):
      if ws.closed: break
      let now = ws.tr.takenBytes
      if now <= taken:
        await ws.abort()
        break
      taken = now
  finally: dropTask(last)

proc writeControl(link: WsLink): Future[void] {.async.} =
  ## Write the control frames that are due. A failure is left to the read side: the peer
  ## may have gone, and the frames that arrived before that must still reach the caller.
  ## Not a timeout: part of a frame may be out, so that one ends the WebSocket.
  link.writing = true
  try:
    while link.open and (link.pongDue or link.pingDue):
      var frame: string
      if link.pongDue:
        link.pongDue = false
        frame = encodeFrame(opPong, move(link.pong))
      else:
        link.pingDue = false
        frame = encodeFrame(opPing, "")
      discard await guard(link.sendMs, writeFrame(link.tr, frame, control = true), nil)
  except TimeoutError as e:
    link.failure = e
    link.open = false
    await cut(link.tr)                       # wakes the read, which finds `failure`
  except CatchableError: discard
  link.writing = false

proc sendControl(ws: WebSocket, opcode: Opcode, payload = "") =
  ## Have a ping or pong sent, without waiting for it: a peer that has to be read from
  ## before it takes anything would otherwise never get it. Nothing piles up behind a
  ## write that is stuck, since only the latest ping has to be answered (RFC 6455 5.5.3).
  if opcode == opPong:
    ws.link.pong = payload
    ws.link.pongDue = true
  else: ws.link.pingDue = true
  if not ws.link.writing: spawnTask(writeControl(ws.link))

proc startRead(ws: WebSocket): Future[string] =
  ## Read the next inbound chunk ("" on EOF / peer half-close).
  case ws.tr.kind
  of wkH1: ws.tr.conn.recvKept()
  of wkH2: ws.tr.mux.tunnelRecv(ws.tr.stream)
  of wkH3:
    when defined(naviHttp3): ws.tr.qc.tunnelRecv(ws.tr.h3sid)
    else: raise newException(ValueError, "navi: h3 WebSocket without -d:naviHttp3")

proc ended(tr: WsTransport, e: ref CatchableError): ref CatchableError =
  ## What the failure `e` of a read means: nil for a connection that is gone. That is the
  ## end of the transport like any other, on every protocol.
  case tr.kind
  of wkH1: e
  of wkH2: tr.mux.tunnelEnd(e)
  of wkH3:
    when defined(naviHttp3): (if e of QuicSubmittedError: nil else: e)
    else: e

proc peerBusy(ws: WebSocket, last: var int): bool =
  ## Whether the peer is still taking what was sent, so that a ping cannot have been
  ## answered yet.
  case ws.tr.kind
  of wkH1: ws.tr.conn.peerBusy(last)
  of wkH2: ws.tr.mux.peerBusy(last)
  of wkH3:
    when defined(naviHttp3): ws.tr.qc.tunnelBusy(ws.tr.h3sid, last)
    else: false

proc awaitData(ws: WebSocket): Future[void] {.async.} =
  ## Wait until `takeData` has something to say, within `timeouts.read`, and ping the peer
  ## whenever nothing came for `keepAlive`. Nothing is taken here: a cancellation can
  ## arrive together with the data, and the next `receive` finds it then.
  let readMs = case ws.tr.kind
               of wkH1: ws.tr.conn.readMs
               of wkH2: 0                          # its connection sees to that
               of wkH3: (when defined(naviHttp3): ws.tr.readMs else: 0)
  let limited = readMs > 0
  var limit: ReadLimit                             # h1
  var ends = deadlineAfter(readMs)                 # h3
  if limited and ws.tr.kind == wkH1: limit = ws.tr.conn.readLimit
  template limitMs(): int =
    if ws.tr.kind == wkH1: limit.waitMs else: max(remainingMs(ends), 1)
  template expired(): bool =
    if ws.tr.kind == wkH1: ws.tr.conn.readExpired(limit) else: remainingMs(ends) <= 0
  var taken = ws.tr.takenBytes
  var ping = deadlineAfter(ws.keepAlive)
  while ws.failure == nil and not ws.over and not ws.closed:
    if ws.reading == nil: ws.reading = ws.startRead()
    if ws.reading.finished: break
    let ms = min(if limited: limitMs() else: high(int32).int,
                 if ws.keepAlive > 0: max(remainingMs(ping), 1) else: high(int32).int)
    if not limited and ws.keepAlive <= 0:
      await sharedWait(ws.reading)
      continue
    if await(ws.reading.arrives(ms, ws.waiting)) or ws.over: break
    if ws.reading == nil: continue             # another `receive` was given the data
    if limited and expired():
      raise newException(TimeoutError, readTimeoutMsg(readMs))
    if ws.keepAlive <= 0 or remainingMs(ping) > 0: continue
    ping = deadlineAfter(ws.keepAlive)
    case ws.pingOutstanding.quietInterval(ws.peerBusy(taken))
    of qsWait: discard                         # the ping, or its answer, has to wait
    of qsDead:                                 # pinged last interval, still nothing back
      ws.failure = newException(TimeoutError, "navi: websocket keepalive timed out")
      await ws.abort()
    of qsPing: ws.sendControl(opPing)

proc checkReceivable(ws: WebSocket) =
  ## Raise if there is nothing more to receive. For every frame, also one that has been
  ## read already: after a `close` it must be neither delivered nor answered.
  if ws.failure != nil: raise ws.failure.again
  if ws.over: raise newException(IOError, "navi: receive on a closed WebSocket")

proc takeData(ws: WebSocket): bool =
  ## Give the decoder what the read has brought; false at the end of the transport.
  if ws.reading != nil and ws.reading.finished:
    let reading = move(ws.reading)
    try:
      let chunk = reading.read()
      if ws.over: discard                      # too late: the caller has closed it
      elif chunk.len > 0:
        ws.pingOutstanding = false             # any inbound byte proves liveness
        ws.dec.feed(chunk)
        return true
      elif ws.link.failure == nil and ws.failure == nil: ws.eof = true
    except CatchableError as e:
      if ws.failure == nil and not ws.over:
        ws.failure = if ws.link.failure != nil: ws.link.failure else: ws.tr.ended(e)
        ws.eof = ws.failure == nil
  if ws.link.failure != nil and ws.failure == nil and not ws.over:
    ws.failure = ws.link.failure
  ws.checkReceivable()
  if ws.eof: return false
  if ws.closed: raise newException(IOError, "navi: receive on a closed WebSocket")
  true

template nextData(ws: WebSocket): bool =
  ## `takeData` once there is any; it drops the connection at its end or on an error. A
  ## template, because the bytes must not wait in a future between here and the decoder.
  await ws.awaitData()
  var more = false
  try: more = ws.takeData()
  except CatchableError:
    # (A `close` may be under way, which this must not cut short.)
    if ws.failure != nil or not ws.over: await ws.abort()
    raise
  if not more:                                 # now, so that it is not leaked when the
    ws.open = false                            # caller's close() no-ops
    await ws.closeRaw()
  more

proc closeRaw(ws: WebSocket): Future[void] {.async.} =
  ## Tear down the transport exactly once (h2/h3: half-close the stream, then the
  ## dedicated connection). Idempotent, so a peer-close EOF, an explicit close, and
  ## the streaming error handlers can all call it without a double close of the
  ## dedicated mux/QUIC connection (which would leak or double-free).
  if ws.closed: return
  ws.closed = true
  ws.forgetRead()
  disarm(ws.guard)
  case ws.tr.kind
  of wkH1: await ws.tr.conn.close()
  of wkH2:                     # the connection goes even if the goodbye is cancelled
    try: await ws.goodbye(ws.tr.mux.tunnelClose(ws.tr.stream))
    finally: await ws.tr.mux.close()
  of wkH3:
    when defined(naviHttp3):
      try: await ws.tr.qc.tunnelClose(ws.tr.h3sid)
      finally: await ws.tr.qc.closeConn()

proc orphanGuard(client: Navi, mux: H2Mux): StreamGuard =
  ## The guard for the dedicated h2 connection of a WebSocket (h1: `connGuard`).
  newStreamGuard(proc() {.gcsafe, raises: [].} =
    runSoon(proc() {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        try: client.trackOrphan(closeOrphanMux(mux))
        except Exception: discard))

when defined(naviHttp3):
  proc orphanGuard(client: Navi, qc: QuicConn): StreamGuard =
    newStreamGuard(proc() {.gcsafe, raises: [].} =
      runSoon(proc() {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          try: client.trackOrphan(closeOrphanQuic(qc))
          except Exception: discard))

proc doWebsocketH1(client: Navi, u: Url, headers: Headers,
                   maxMessageBytes, keepAlive: int,
                   abort: CancelToken): Future[WebSocket] {.async.} =
  ## WebSocket over an HTTP/1.1 Upgrade (RFC 6455): the universal transport.
  let conn = await connect(u.host, u.port, u.isTls, client.config.tls,
                           tunnelProxy(client.config, u), @[],
                           client.config.connectMs, client.config.readMs,
                           abort = abort)
  let hook = onAbort(abort, shutdownConn(conn))
  defer: abort.disarmHook(hook)
  let key = genKey()
  # Close the connection on any handshake failure (its close is async, so this
  # uses try/except rather than defer).
  try:
    await conn.sendAll(upgradeRequest(u, key, headers))
    # Same bounded, resumable head read as the sync handshake: see `finalHeadEnd` (#406).
    var buf = ""
    var start, scanned = 0
    var headEnd = finalHeadEnd(buf, start, scanned)
    while headEnd < 0:
      let chunk = await conn.recvSome()
      if chunk.len == 0:
        raise newException(IOError, "navi: websocket handshake closed by peer")
      buf.add chunk
      headEnd = finalHeadEnd(buf, start, scanned)
    headEnd += 4
    let head = buf[start ..< headEnd]
    let answer = parseHandshake(head)
    if not validate101(head, key):
      raise rejected(answer.status, answer.headers, "websocket upgrade rejected: " &
        head.splitLines[0])
    checkNegotiated(headers, answer.status, answer.headers)
    result = client.newWebSocket(WsTransport(kind: wkH1, conn: conn),
                                 connGuard(conn, nil), answer.headers,
                                 maxMessageBytes, keepAlive)
    if buf.len > headEnd:
      result.dec.feed(buf[headEnd .. ^1])
  except CatchableError:
    await conn.close()
    raise

proc doWebsocketH2(client: Navi, u: Url, headers: Headers,
                   maxMessageBytes, keepAlive: int,
                   abort: CancelToken): Future[WebSocket] {.async.} =
  ## WebSocket over HTTP/2 Extended CONNECT (RFC 8441). Dials a dedicated h2
  ## connection (ALPN "h2"), opens a CONNECT stream with `:protocol=websocket`,
  ## and tunnels frames as DATA. Sec-WebSocket-Key/Accept are not used over h2.
  client.config.checkH2Windows()
  let conn = await connect(u.host, u.port, u.isTls, client.config.tls,
                           tunnelProxy(client.config, u), @["h2", "http/1.1"],
                           client.config.connectMs, client.config.readMs,
                           abort = abort)
  if conn.protocol != "h2":
    let got = if conn.protocol.len > 0: conn.protocol else: "http/1.1"
    await conn.close()
    raise newException(ProtocolError,
      "navi: WebSocket over h2 requested but the server negotiated " & got)
  # The tunnel mux is neither capped nor decoding (see newH2TunnelMux): the tunnel
  # is not a response body, so `maxResponseBytes` must not bound it (#470), and a
  # CONNECT 2xx carrying `content-encoding` must not turn the tunnel into an
  # (uncapped) decoder. `maxMessageBytes` is the WebSocket's size bound, as on the
  # h1 and h3 legs.
  let mux = await newH2TunnelMux(conn, client.config.h2KeepAliveMs,
                                 client.config.h2StreamWindow, client.config.h2ConnWindow)
  let hook = onAbort(abort, client.trackOrphan(closeOrphanMux(mux)))
  defer: abort.disarmHook(hook)
  try:
    # One field policy for every Extended CONNECT (h2 and h3): wsExtraFields drops
    # the h1-only handshake fields and the hop-by-hop ones, and adds
    # sec-websocket-version. h2ConnectHeaderList then applies the h2 rules.
    let reqHeaders = initHeaders(wsExtraFields(headers))
    let stream = await mux.openConnect(h2ConnectHeaderList(u, "websocket", reqHeaders))
    let answer = stream.respSnapshot
    if answer.status < 200 or answer.status >= 300:   # RFC 8441 5: any 2xx accepts
      raise rejected(answer.status, initHeaders(answer.headers),
        "WebSocket over h2 rejected with :status " & $answer.status)
    checkNegotiated(headers, answer.status, initHeaders(answer.headers))
    result = client.newWebSocket(WsTransport(kind: wkH2, mux: mux, stream: stream),
                                 client.orphanGuard(mux), initHeaders(answer.headers),
                                 maxMessageBytes, keepAlive)
  except CatchableError:
    await mux.close()
    raise

when defined(naviHttp3):
  proc doWebsocketH3(client: Navi, u: Url, headers: Headers,
                     maxMessageBytes, keepAlive: int,
                     abort: CancelToken): Future[WebSocket] {.async.} =
    ## WebSocket over HTTP/3 Extended CONNECT (RFC 9220). Dials a dedicated h3
    ## (QUIC) connection to the origin and opens a CONNECT `:protocol=websocket`
    ## stream, tunnelling frames as DATA. Sec-WebSocket-Key/Accept are not used.
    if not client.config.allowsH3(u):
      # QUIC cannot go through the proxy, and going around it is not navi's call (#483).
      raise newException(ProtocolError,
        "navi: a WebSocket over h3 cannot use the configured proxy or Unix socket; " &
        "allow H1 or H2 in config.http")
    # WS frames stream via read_body, so no buffered body cap.
    let qc = await openQuicConn(u.host, u.port, u.host, client.config.tls,
                                client.config.connectMs, client.config.totalMs,
                                u.authority)
    let hook = onAbort(abort, client.trackOrphan(closeOrphanQuic(qc)))
    defer: abort.disarmHook(hook)
    try:
      let (sid, status, fields) = await qc.openConnect(u.requestTarget,
                                               wsExtraFields(headers), "websocket")
      if status < 200 or status >= 300:  # RFC 9220 / 8441 5: any 2xx accepts it
        raise rejected(status, initHeaders(fields),
          "WebSocket over h3 rejected with :status " & $status)
      checkNegotiated(headers, status, initHeaders(fields))
      result = client.newWebSocket(WsTransport(kind: wkH3, qc: qc, h3sid: sid,
                                               readMs: client.config.readMs),
                                   client.orphanGuard(qc), initHeaders(fields),
                                   maxMessageBytes, keepAlive)
    except CatchableError:
      await qc.closeConn()
      raise

proc doWebsocket(client: Navi, url: string,
                 headers: Headers, maxMessageBytes, keepAlive: int,
                 abort: CancelToken): Future[WebSocket] {.async.} =
  # ws:// -> http://, wss:// -> https:// (#435)
  let u = parseWsUrl($join(client.config.prefixUrl, url))
  checkHandshake(u, headers)
  let httpset = client.config.http
  if httpset.card == 0 or H1 in httpset:             # h1 is the universal ws transport
    return await client.doWebsocketH1(u, headers, maxMessageBytes, keepAlive, abort)
  elif H2 in httpset and u.isTls:                    # opt-in h2 (RFC 8441) by excluding H1
    return await client.doWebsocketH2(u, headers, maxMessageBytes, keepAlive, abort)
  elif H3 in httpset and u.isTls:                    # opt-in h3 (RFC 9220): config.http = {H3}
    when defined(naviHttp3):
      return await client.doWebsocketH3(u, headers, maxMessageBytes, keepAlive, abort)
    else:
      raise newException(ProtocolError,
        "navi: WebSocket over h3 requires a -d:naviHttp3 build")
  else:
    raise newException(ProtocolError,
      "navi: config.http " & $httpset & " permits no usable WebSocket transport " &
      "(h2/h3 need TLS)")

proc websocket*(client: Navi, url: string,
                headers = initHeaders(),
                maxMessageBytes = 0, keepAlive = 0): Future[WebSocket] {.async.} =
  ## Open a WebSocket connection. Accepts `ws://` / `wss://` (or http/https);
  ## `wss` uses TLS. The transport follows `config.http`: h1 Upgrade (RFC 6455) is
  ## used whenever H1 is allowed (the universal path); to tunnel over Extended
  ## CONNECT instead, exclude H1 -- `config.http = {H2}` for h2 (RFC 8441) or
  ## `{H3}` for h3 (RFC 9220, needs `-d:naviHttp3`). The whole open is bounded by
  ## `timeout`. Use `send`, `receive`, and `close`.
  ##
  ## `maxMessageBytes` caps a reassembled message: as soon as a frame's header goes past it
  ## `receive` closes with 1009 and raises `WsMessageTooLarge`. Set it for untrusted
  ## servers, since a peer can otherwise grow one message without bound via continuation
  ## frames: with 0 only a single frame is limited, to 64 MiB. `stream()` has no limit.
  ##
  ## `config.timeouts.total` bounds the open, then each send; `timeouts.read` bounds a
  ## wait for data, and a send the peer takes nothing of. A send that times out raises
  ## `TimeoutError` and ends the WebSocket.
  ##
  ## `keepAlive` (ms, 0 = off) sends a ping after that long with no data *while a
  ## `receive` is in progress*, and raises `TimeoutError` (closing the connection) if
  ## another interval passes with still nothing back -- so a dead peer is detected
  ## instead of awaiting forever.
  let abort = newAbort(client.config.totalMs, nil)
  result = await guard(client.config.totalMs,
    doWebsocket(client, url, headers, maxMessageBytes, keepAlive, abort), nil, abort)

proc checkNoWriter(ws: WebSocket) =
  ## A message must not start inside another one: the fragments of two would mix, and the
  ## peer fails the connection (RFC 6455 5.4). Raise instead of waiting for the end of the
  ## block: the caller may be in that block itself, which nothing here can tell.
  if ws.streaming:
    raise newException(IOError, "navi: a stream(writer) block is open on this WebSocket")

proc send*(ws: WebSocket, data: string, binary = false): Future[void] {.async.} =
  ## Send a text (default) or binary message. Client frames are masked. Raises
  ## `IOError` once the WebSocket is closed (or closing), rather than writing into
  ## a torn-down transport and failing with whatever the socket layer says, and as long
  ## as a `stream(writer)` block is open, in this task or another. Text must be UTF-8, or
  ## it raises `ValueError`.
  if not ws.open: raise newException(IOError, "navi: send on a closed WebSocket")
  ws.checkNoWriter()
  if not binary: checkText(data)
  await ws.sendRaw(encodeFrame(if binary: opBinary else: opText, data))

proc ping*(ws: WebSocket, data = ""): Future[void] {.async.} =
  ## Send a ping. Raises `IOError` on a closed WebSocket (see `send`).
  if not ws.open: raise newException(IOError, "navi: ping on a closed WebSocket")
  if data.len > 125: raise newException(ValueError, "navi: WebSocket ping over 125 bytes")
  await ws.sendRaw(encodeFrame(opPing, data), control = true)

proc failClose(ws: WebSocket, e: ref CatchableError): Future[void] {.async.} =
  ## Fail the connection after the protocol error `e` (RFC 6455 7.1.7): tell the peer why
  ## (best effort), then tear the transport down. Idempotent, and it never raises
  ## over the error that triggered it, so a caller can `raise` straight after. Nothing
  ## that was read after the error is of any use, so a later receive gets `e` again.
  if ws.failure == nil: ws.failure = e
  ws.dec = default(WsDecoder)
  ws.asmb = default(WsAssembler)
  if ws.open:
    ws.open = false
    try: await ws.goodbye(ws.sendRaw(encodeFrame(opClose, closePayload(closeCodeFor(e)))))
    except CatchableError: discard
  try: await ws.closeRaw()
  except CatchableError: discard

proc receive*(ws: WebSocket): Future[WsMessage] {.async.} =
  ## Await a full message, answering pings and reassembling fragments. A close
  ## returns `wmClose` (and the connection is then closed). A protocol error from
  ## the peer fails the connection (close 1002, or 1007 for text that is not UTF-8) and
  ## raises.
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
      # frame, bad length) is a protocol error like any other: fail the connection
      # instead of leaving the transport open with a desynced decoder.
      try:
        got = ws.dec.next(f, ws.maxMessageBytes, ws.asmb.held)
      except CatchableError as e:                # (or one that is too large)
        await ws.failClose(e)
        raise
      if got: break
      if not ws.nextData:
        # RFC 6455 7.4.1: a transport that ends without a close frame is 1006, a
        # code that only ever surfaces locally. The streaming path reports the
        # same, so an abrupt EOF looks identical whichever way you read.
        ws.over = true
        return WsMessage(kind: wmClose, closeCode: closeAbnormal)
    var o: WsOutcome
    try:
      # `move`: `offer` takes the frame as a sink and carries its payload into the
      # delivered message, so the message is never copied on the way out (#411).
      # `f` is refilled wholesale by the next `dec.next(f)`.
      o = ws.asmb.offer(move(f), ws.maxMessageBytes, rejectMasked = true)
    except CatchableError as e:
      # A message that is too large, or a protocol error (a masked server frame, a
      # bad close body or code, invalid UTF-8, broken fragmentation): tell the peer why
      # and tear the transport down, else it leaks and the assembler stays
      # desynced for the next receive.
      await ws.failClose(e)
      raise
    case o.reply
    of wrPong:
      ws.sendControl(opPong, o.replyPayload)
    of wrCloseEcho:
      ws.over = true
      if ws.open:
        try: await ws.goodbye(ws.sendRaw(encodeFrame(opClose, o.replyPayload)))
        except CatchableError: discard
        ws.open = false
        await ws.closeRaw()
    of wrNone: discard
    if o.ready: return o.message

proc protocol*(ws: WebSocket): string =
  ## The subprotocol the server selected from those offered in the
  ## `Sec-WebSocket-Protocol` header; "" when it selected none.
  ws.headers.get("sec-websocket-protocol")

proc close*(ws: WebSocket, code = closeNormal, reason = ""): Future[void] {.async.} =
  ## Send a close frame (if still open) and tear the transport down. Idempotent: safe
  ## after a peer-close, which already set open=false and tore down -- the transport
  ## teardown still runs (once) so an already-closed h2/h3 connection is not leaked.
  ##
  ## `code` must be one that may appear on the wire (1000 to 1003, 1007 to 1014, 3000 to
  ## 4999) and `reason` UTF-8 of up to 123 bytes. Anything else raises `ValueError`, but
  ## only while a close frame would actually be sent. Once the socket is closed there is
  ## nothing to send, so mirroring a code `receive` reported (`ws.close(m.closeCode)`,
  ## which is 1005 or 1006 after a codeless close or an abrupt EOF) is a safe no-op.
  ##
  ## Sends that are still under way are finished first, unless the peer takes nothing for
  ## a second: they fail then, and the connection is dropped without a close frame.
  if ws.open:
    checkClose(code, reason)
    ws.open = false
    ws.over = true
    try: await ws.goodbye(ws.sendRaw(encodeFrame(opClose, closePayload(code, reason))))
    except CatchableError as e:
      await ws.abort()                   # no goodbye if nobody waits for it
      raiseCancellation(e)
  ws.over = true
  await ws.closeRaw()

# --- WebSocket streaming (a large message, one frame at a time) ---

type
  WsReader* = ref object
    ## A message being received incrementally. Consume with `each`/`readChunk`.
    ws: WebSocket
    kind*: WsMessageKind
    closeCode*: uint16       ## set when `kind` is wmClose, or when a close ends the
                             ## stream early: the peer's code, 1005 when it sent none,
                             ## 1006 when the transport just ended (as `receive`), and
                             ## 1002 or 1007 when a protocol error failed the connection
    first: string
    hasFirst: bool
    done: bool
    failed: ref CatchableError  ## the error that ended the stream; see `readChunk`
    utf8: WsUtf8Scanner      ## running UTF-8 check for a text message (RFC 6455 8.1)
  WsWriter* = ref object
    ## A message being sent incrementally; `write` each fragment.
    ws: WebSocket
    binary: bool
    started: bool
    done: bool               ## the `stream` block has ended
    utf8: WsUtf8Scanner      ## running check of the text that is sent

proc takeDataFrame(ws: WebSocket, f: var Frame): bool =
  ## The next non-control frame that has arrived (data/continuation/close), or a piece of a
  ## large one, answering pings.
  while ws.dec.nextPiece(f):
    # RFC 6455 5.1: a server-to-client frame must never be masked. `receive` rejects
    # one through `offer(rejectMasked = true)`; the streaming path checks it here so
    # a masked frame cannot slip past (a masked close would otherwise be echoed back).
    if f.masked:
      raise newException(ValueError, "navi: masked WebSocket frame received from server")
    case f.opcode
    of opPing: ws.sendControl(opPong, f.payload)
    of opPong: discard
    else: return true

template readDataFrame(ws: WebSocket, f: var Frame, eof: var bool) =
  ## Wait for the next non-control frame. A transport EOF yields a synthetic close frame
  ## with `eof` set, which the close paths report as 1006 without validating or echoing
  ## it (it never came from the peer). A template for the same reason as `nextData`.
  while true:
    var got = false
    ws.checkReceivable()
    try: got = ws.takeDataFrame(f)
    except CatchableError as e:                    # a malformed frame fails the connection
      await ws.failClose(e)                    # (see receive)
      raise
    if got: break
    if not ws.nextData:
      # 1006 in the synthetic frame, so the reader reports the same code as
      # `receive` does for a bodiless EOF. The `eof` flag keeps it out of the
      # peer-close checks: it is neither validated nor echoed back (and the
      # close handlers only send while `open`, which EOF just cleared).
      f = Frame(fin: true, opcode: opClose, payload: closePayload(closeAbnormal))
      eof = true
      break

proc closeOnFrame(ws: WebSocket, f: Frame): Future[void] {.async.} =
  ## Echo a peer close and drop the transport (used when a close interrupts a stream).
  ws.over = true
  if ws.open:
    try: await ws.goodbye(ws.sendRaw(encodeFrame(opClose, f.payload)))
    except CatchableError: discard
    ws.open = false
    await ws.closeRaw()

proc closeFromPeer(ws: WebSocket, f: Frame, eof: bool): Future[uint16] {.async.} =
  ## Handle a close that ended a streamed read, and report its code. A synthetic
  ## EOF frame is 1006, with nothing to validate or echo. A real close frame is
  ## checked exactly as `receive` does (`parseClose`): a 1-byte body, a code that
  ## must never appear on the wire, or a non-UTF-8 reason is a protocol error, so
  ## fail the connection and raise rather than echo the bad frame back.
  if eof:
    ws.over = true
    return closeAbnormal
  var code: uint16
  try:
    code = parseClose(f).code
  except ValueError as e:
    await ws.failClose(e)
    raise
  await ws.closeOnFrame(f)
  return code

proc openStreamReader(ws: WebSocket): Future[WsReader] {.async.} =
  result = WsReader(ws: ws)
  var f: Frame
  var eof = false
  ws.readDataFrame(f, eof)
  case f.opcode
  of opText, opBinary:
    result.kind = if f.opcode == opText: wmText else: wmBinary
    result.first = move(f.payload)
    result.hasFirst = true
    result.done = f.fin
  of opClose:
    result.kind = wmClose
    result.done = true
    result.closeCode = await ws.closeFromPeer(f, eof)   # validated as in `receive`
  else:
    # A desync is a protocol error like any other: fail the connection (1002)
    # rather than leaving the transport open behind the raise (#284).
    let e = newException(IOError,
      "navi: WebSocket message started with a continuation frame")
    await ws.failClose(e)
    raise e

proc checkTextUtf8(r: WsReader, chunk: string): Future[void] {.async.} =
  ## Validate a streamed text message's UTF-8 as it arrives (RFC 6455 8.1). The
  ## whole message is never buffered here, so each chunk is checked on arrival,
  ## with a code point split across frames carried into the next chunk and
  ## required to be complete once the message ends. A failure is a protocol
  ## error: fail the connection, then raise.
  if r.kind != wmText: return
  if not r.utf8.scanUtf8(chunk) or (r.done and r.utf8.midCodePoint):
    let e = invalidText()
    await r.ws.failClose(e)
    raise e

proc protocolFailed(r: WsReader, e: ref CatchableError) =
  ## Record that a protocol error ended this stream. Every rejection on the reading
  ## path fails the connection with `closeCodeFor`, so the reader is left done and reporting
  ## that code whichever check rejected the peer: a close with a bad body or code
  ## and a masked close (rejected a step earlier, in `readDataFrame`, before the
  ## frame ever reaches the close handling) read identically to a caller that
  ## inspects the reader after catching.
  r.done = true
  r.closeCode = closeCodeFor(e)

proc cutOff(r: WsReader, code: uint16) =
  ## A close came before the end of the message, which must not pass for a whole one.
  r.done = true
  r.closeCode = code
  r.failed = newException(IOError,
    "navi: WebSocket closed in the middle of a message (code " & $code & ")")

proc readChunk*(r: WsReader): Future[string] {.async.} =
  ## The next chunk of the streamed message (one frame's payload, or up to 64 KiB of a
  ## frame larger than that, as it arrives), or "" at its end. A message that a close cuts
  ## off raises an `IOError`, and `closeCode` is set then. An error is raised by every
  ## later call as well, except a `TimeoutError` of `timeouts.read`, after which it goes
  ## on.
  ##
  ## Frames without a payload are skipped, since "" would tell of the end. The server may
  ## send nothing else for `timeouts.read` at most, or it could keep this going for good.
  if r.failed != nil: raise r.failed.again
  if r.done and not r.hasFirst: return ""
  try:
    r.ws.checkReceivable()
    let ends = deadlineAfter(r.ws.readMs)
    while true:
      var chunk: string
      if r.hasFirst:
        r.hasFirst = false
        # Hand the buffered frame over instead of copying it: the reader kept a live
        # copy of the first frame for its whole lifetime otherwise (#411).
        chunk = move(r.first)
      else:
        var f: Frame
        var eof = false
        r.ws.readDataFrame(f, eof)
        case f.opcode
        of opContinuation:
          r.done = f.fin
          chunk = move(f.payload)
        of opClose:
          r.cutOff(closeAbnormal)                         # if the goodbye is cancelled
          r.cutOff(await r.ws.closeFromPeer(f, eof))      # validated, as in `receive`
          raise r.failed
        else:
          let e = newException(IOError, "navi: expected a continuation frame mid-message")
          await r.ws.failClose(e) # tear down, don't just raise (#284)
          raise e
      await r.checkTextUtf8(chunk)
      if chunk.len > 0 or r.done: return chunk
      if r.ws.readMs > 0 and remainingMs(ends) <= 0:
        raise newException(TimeoutError, readTimeoutMsg(r.ws.readMs))
      await fairYield()        # one read can bring tens of thousands of these
  except CatchableError as e:
    raiseCancellation(e)
    if r.ws.failure != nil: r.failed = r.ws.failure
    # A masked or otherwise malformed frame, or bad UTF-8.
    if e of ValueError: r.protocolFailed(e)
    raise

proc leaveMessage(ws: WebSocket): Future[void] {.async.} =
  ## Close the connection in the middle of a message, which cannot be completed.
  ws.open = false
  ws.over = true
  try: await ws.closeRaw()
  except CatchableError: discard

proc drain*(r: WsReader, sink: BodySink): Future[void] {.async.} =
  ## Deliver the message's chunks to `sink`; on a sink error close the connection (a
  ## half-read message cannot be resumed) and re-raise. Prefer the `each` template.
  try:
    while true:
      let chunk = await r.readChunk()
      if chunk.len == 0: break
      # the sink type carries no raises annotation; discharge chronos's strict
      # effects here (it raises at most CatchableError), as the HTTP drain does.
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          await sink(chunk)
  except CatchableError:
    await r.ws.leaveMessage()
    raise

template each*(r: WsReader; chunk, body: untyped): untyped =
  ## Run `body` for each chunk of the streamed message. `body` runs as a proc, so
  ## `break`/`continue`/`return` cannot escape it; raise to stop early. The `await`
  ## is baked in, so there is none on the `each` line.
  await r.drain(proc(chunk: string): Future[void] {.async.} = body)

template stream*(ws: WebSocket): untyped =
  ## Begin receiving the next message as a stream of chunks (one per frame, or several of
  ## at most 64 KiB for a larger frame). `kind` is set from the first frame. Consume with
  ## `each`/`readChunk`. No size limit applies, `maxMessageBytes` included -- you bound your
  ## own sink. Returns a `Future[WsReader]`, so:
  ##   let reader = await ws.stream()
  openStreamReader(ws)

proc openWriter(ws: WebSocket, binary: bool): WsWriter =
  ## Not constructed in the `stream` templates, whose `ws` parameter would replace the
  ## name of the field as well.
  ws.checkNoWriter()
  ws.streaming = true
  WsWriter(ws: ws, binary: binary)

proc write*(w: WsWriter, data: string): Future[void] {.async.} =
  ## Append a fragment to the message being streamed out. Text must be UTF-8 (else
  ## `ValueError`), though a write may end in the middle of a code point. Raises `IOError`
  ## once the WebSocket is closed (or closing), like `send`, rather than writing a fragment
  ## into a torn-down transport and failing with whatever the socket layer says.
  if not w.ws.open: raise newException(IOError, "navi: write on a closed WebSocket")
  if w.done: raise newException(IOError, "navi: write after the end of the message")
  if not w.binary:
    var utf8 = w.utf8                # (a code point may be split across two writes)
    if not utf8.scanUtf8(data): raise newException(ValueError, notText)
    w.utf8 = utf8
  if not w.started:
    w.started = true                     # now, or a second `write` opens a message too
    await w.ws.sendRaw(encodeFrame(if w.binary: opBinary else: opText, data, fin = false))
  else:
    await w.ws.sendRaw(encodeFrame(opContinuation, data, fin = false))

proc leaveMessage(w: WsWriter): Future[void] =
  w.done = true
  w.ws.leaveMessage()

proc abandon(w: WsWriter) = w.done = true
  ## After a Defect: the message must not look complete, and the connection takes no other.

proc finishWrite(w: WsWriter): Future[void] {.async.} =
  ## Send the terminating fin frame (an empty continuation, or an empty text/binary
  ## frame for a message with no `write`s), unless the block has failed. Raises `IOError`
  ## on a closed WebSocket (see `write`).
  if w.done: return
  w.done = true
  try:
    if not w.ws.open: raise newException(IOError, "navi: write on a closed WebSocket")
    if w.utf8.midCodePoint: raise newException(ValueError, notText)
    let opcode = if w.started: opContinuation elif w.binary: opBinary else: opText
    await w.ws.sendRaw(encodeFrame(opcode, "", fin = true))
    w.ws.streaming = false
  except CatchableError:
    await w.leaveMessage()
    raise

template streamOut(ws: WebSocket; writer: untyped; isBinary: bool; body: untyped) =
  block:
    let writer {.inject.} = openWriter(ws, isBinary)
    try: body
    except CatchableError:
      await writer.leaveMessage()
      raise
    except Defect:
      writer.abandon()
      raise
    finally: await writer.finishWrite()      # also when `body` leaves by `return` or `break`

template stream*(ws: WebSocket; writer, body: untyped): untyped =
  ## Send the next message as a stream of text fragments: `await writer.write(chunk)`
  ## inside the block; the final (fin) frame is sent on block exit. On an exception
  ## the partial message cannot be completed, so the connection is closed.
  ##
  ## Nothing else can be sent until the block ends: `send` and a second `stream(writer)`
  ## raise `IOError`, whichever task they are called from. Pings, pongs and `close` pass.
  streamOut(ws, writer, false, body)

template streamBinary*(ws: WebSocket; writer, body: untyped): untyped =
  ## Like `stream(writer)`, but the message is binary.
  streamOut(ws, writer, true, body)
