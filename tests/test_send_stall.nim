## The sync client against a peer that stops reading: an upload and a WebSocket send end
## within the timeouts instead of blocking for good. tests/interop/send_stall.sh covers
## TLS, h2 and the async clients; this is the part that needs nothing but threads, so it
## runs on every platform.
import unittest
import std/[atomics, monotimes, net, os, strutils, times]
import navi
import navi/core/response          # navi's TimeoutError
import ./support_ws
when defined(linux): import ./support_reader

let big = repeat('x', 32 shl 20)   # more than any kernel buffers

type Deaf = object
  port: ptr int
  ready, done: ptr Atomic[bool]

proc serveDeaf(ctx: Deaf) {.thread.} =
  ## Take one connection and read nothing from it until `done`.
  let server = newSocket()
  server.bindAddr(Port(0), "127.0.0.1")
  server.listen()
  ctx.port[] = server.getLocalAddr()[1].int
  ctx.ready[].store(true)
  var client: Socket
  server.accept(client)
  while not ctx.done[].load: sleep(5)
  client.close()
  server.close()

when defined(ssl):
  proc serveDribble(ctx: Deaf) {.thread.} =
    ## Take one TLS connection, read nothing from it, and send a record that never ends, a
    ## byte at a time, until `done`.
    let server = newSocket()
    server.bindAddr(Port(0), "127.0.0.1")
    server.listen()
    ctx.port[] = server.getLocalAddr()[1].int
    ctx.ready[].store(true)
    var client: Socket
    server.accept(client)
    let dir = currentSourcePath.parentDir / "fixtures" / "tls"
    let tls = newContext(verifyMode = CVerifyNone, certFile = dir / "localhost.cert.pem",
                         keyFile = dir / "localhost.key.pem")
    let raw = newSocket(client.getFd, buffered = false)
    try:
      tls.wrapConnectedSocket(client, handshakeAsServer)
      raw.send("\x17\x03\x03\x40\x00", flags = {})
      while not ctx.done[].load:
        raw.send("x", flags = {})
        sleep(50)
    except CatchableError: discard
    raw.close()
    server.close()

proc config(read, total: int): NaviConfig =
  result = initNaviConfig()
  result.timeouts = default(typeof(result.timeouts))
  result.timeouts.read = read
  result.timeouts.total = total
  result.retry.limit = 0

template timedOutAfter(body: untyped): int =
  let start = getMonoTime()
  var timedOut = false
  try: body
  except response.TimeoutError: timedOut = true
  check timedOut
  int((getMonoTime() - start).inMilliseconds)

suite "sends to a peer that stops reading (sync)":
  test "an upload should end after the read timeout, and after the total one":
    for (read, total) in [(300, 0), (0, 500)]:
      var th: Thread[Deaf]
      var port: int
      var ready, done: Atomic[bool]
      createThread(th, serveDeaf, Deaf(port: addr port, ready: addr ready, done: addr done))
      while not ready.load: sleep(1)
      let api = newNavi(config(read, total))
      let ms = timedOutAfter: discard api.post("http://127.0.0.1:" & $port & "/", body = big)
      check ms in 250 .. 10_000
      api.close()
      done.store(true)
      joinThread(th)

  when defined(ssl):
    test "a TLS record that comes byte by byte should not renew the read timeout":
      for size in [0, 32 shl 20]:              # while it waits, and while it sends
        checkpoint "body of " & $size
        var th: Thread[Deaf]
        var port: int
        var ready, done: Atomic[bool]
        createThread(th, serveDribble,
                     Deaf(port: addr port, ready: addr ready, done: addr done))
        while not ready.load: sleep(1)
        var cfg = config(500, 8000)            # (so that it fails rather than hangs)
        cfg.http = {H1}
        cfg.tls.insecureSkipVerify = true
        let api = newNavi(cfg)
        let ms = timedOutAfter:
          discard api.post("https://127.0.0.1:" & $port & "/", body = repeat('x', size))
        check ms in 450 .. 4_000
        api.close()
        done.store(true)
        joinThread(th)

  test "a WebSocket send should end likewise and close the WebSocket":
    for (read, total) in [(300, 0), (0, 500)]:
      var th: Thread[WsSrv]
      var port: int
      startWsLate(th, port)
      let api = newNavi(config(read, total))
      let ws = api.websocket("ws://127.0.0.1:" & $port & "/")
      let ms = timedOutAfter: ws.send(big)
      check ms in 250 .. 10_000
      expect IOError: ws.send("more")
      ws.close()
      api.close()
      joinThread(th)

  test "timeouts.total should bound the open of a WebSocket, not its life":
    var th: Thread[WsSrv]
    var port: int
    startWsLate(th, port)
    let api = newNavi(config(0, wsLateMs div 2))
    let ws = api.websocket("ws://127.0.0.1:" & $port & "/")
    check ws.receive().data == "late"
    ws.close()
    api.close()
    joinThread(th)

when defined(linux):
  suite "sync: a peer that is slow to take an upload":
    test "timeouts.read should start when it has taken all of it":
      # The body fits in the kernel's buffers, so the client is done writing at once.
      let peer = startReader(rkSlow, chunk = 2048,
                             reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
      var cfg = initNaviConfig()
      cfg.timeouts = default(typeof(cfg.timeouts))
      cfg.timeouts.read = 800
      cfg.retry.limit = 0
      let api = newNavi(cfg)
      let res = api.post("http://127.0.0.1:" & $peer.port & "/",
                         body = repeat('x', 200_000))
      check res.status == 200
      check peer.received == 200_000
      api.close()
      peer.stop()
