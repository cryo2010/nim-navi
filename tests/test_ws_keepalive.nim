## The keepalive of a sync WebSocket, which has to go by what the peer's WebSocket says and
## not by whether the socket can be read, and `timeouts.read` beside it.
import unittest
import std/[importutils, monotimes, nativesockets, net, os, strutils]
from std/times import inMilliseconds, initDuration
import navi
from navi {.all.} import WebSocketObj, WsTransport, WsH2, WsKind
import navi/backend/api
import navi/backend/sync as be
import navi/core/response
import navi/proto/h2/[conn, frame]
import ./support_port
import ./support_tls
import ./support_ws

template timed(body: untyped): tuple[why: string, ms: int] =
  block:
    let start = getMonoTime()
    var why = ""
    try: body
    except response.TimeoutError as e: why = e.msg
    (why, int((getMonoTime() - start).inMilliseconds))

proc open(port: int, read, keepAlive: int, ca = ""): WebSocket =
  var cfg = initNaviConfig()
  cfg.timeouts.read = read
  cfg.tls.caFile = ca
  newNavi(cfg).websocket((if ca.len > 0: "wss" else: "ws") & "://127.0.0.1:" & $port & "/",
                         keepAlive = keepAlive)

suite "the keepalive of a sync WebSocket":
  test "timeouts.read should run beside it":
    var th: Thread[WsSrv]
    var port: int
    startWsLate(th, port)                  # says something after `wsLateMs`
    let ws = open(port, read = wsLateMs div 3, keepAlive = 10_000)
    var timeouts = 0
    while true:
      let (why, ms) = timed: check ws.receive().data == "late"
      if why.len == 0: break
      inc timeouts
      check "read timed out" in why
      check ms < 2000
    check timeouts in 1 .. 3               # and nothing is lost by it
    ws.abort()
    joinThread(th)

  test "a TLS record that has only begun to arrive should not hold it up":
    var th: Thread[WsSrv]
    var port: int
    startWsTorn(th, port, testPki().path("valid"), testPki().dir / "leaf.key")
    let ws = open(port, read = 0, keepAlive = 300, ca = testPki().path("ca"))
    check ws.receive().data == "one"
    let (why, ms) = timed: discard ws.receive()
    check "keepalive timed out" in why
    check ms in 500 .. 3000
    joinThread(th)

# --- h2: a tunnel on a connection of our own, for a peer without TLS and ALPN ----

proc chattyPeer(everyMs: int) {.thread.} =
  ## Accepts any stream as a tunnel. From then on there are PINGs, which the client's h2
  ## layer answers, and nothing in the tunnel.
  let listener = listenAnywhere()
  var c: Socket
  listener.accept(c)
  try:
    c.send(encodeSettings({settingsEnableConnectProtocol: 1'u32}), flags = {})
    var got = ""                         # until the HEADERS of the tunnel are in
    var at = 24                          # the client's preface comes first
    while true:
      while got.len < at + 9: got.add c.recv(4096)
      if got[at + 3] == '\x01': break
      at += 9 + (got[at].int shl 16 or got[at + 1].int shl 8 or got[at + 2].int)
    c.send(encodeHeaders(1, "\x88", endStream = false, endHeaders = true), flags = {})
    var next = getMonoTime()
    while true:
      if getMonoTime() >= next:
        c.send(encodePing("12345678"), flags = {})
        next = next + initDuration(milliseconds = everyMs)
      var ready = @[c.getFd]
      if selectRead(ready, 10) > 0 and c.recv(65536).len == 0: break
  except CatchableError: discard
  c.close()
  listener.close()

proc tunnel(port, read, keepAlive: int): WebSocket =
  privateAccess(WebSocketObj)
  privateAccess(WsTransport)
  privateAccess(WsH2)
  let sock = be.connect("127.0.0.1", port, false, defaultTls(), ProxyTarget(), readMs = read)
  let h2 = initH2Conn(0)
  sock.sendAll(h2.preamble())
  let sid = h2.openTunnelStream()
  sock.sendAll(h2.encodeRequestHead(sid, @[(":method", "CONNECT"),
    (":protocol", "websocket"), (":scheme", "https"), (":path", "/"), (":authority", "x")]))
  while not h2.headersReady(sid): sock.sendAll(h2.feed(sock.recvSome()))
  (ref WebSocketObj)(tr: WsTransport(kind: wkH2, h2c: WsH2(sock: sock, h2: h2, sid: sid)),
                     open: true, readMs: read, keepAlive: keepAlive)

suite "the keepalive of a sync WebSocket over h2":
  for everyMs in [50, 5000]:
    test "frames of the connection should not pass for the peer's, every " & $everyMs & " ms":
      var th: Thread[int]
      createThread(th, chattyPeer, everyMs)
      let ws = tunnel(awaitPort(), read = 0, keepAlive = 300)
      let (why, ms) = timed: discard ws.receive()
      check "keepalive timed out" in why
      check ms in 500 .. 3000
      joinThread(th)

  test "timeouts.read should run beside it":
    var th: Thread[int]
    createThread(th, chattyPeer, 5000)
    let ws = tunnel(awaitPort(), read = 300, keepAlive = 10_000)
    for _ in 1 .. 2:
      let (why, ms) = timed: discard ws.receive()
      check "read timed out" in why
      check ms in 250 .. 2000
    ws.abort()
    joinThread(th)
