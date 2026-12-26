## The sync client against a peer that stops reading: an upload and a WebSocket send end
## within the timeouts instead of blocking for good. tests/interop/send_stall.sh covers
## TLS, h2 and the async clients; this is the part that needs nothing but threads, so it
## runs on every platform.
import unittest
import std/[monotimes, os, strutils, times]
import navi
import navi/core/response          # navi's TimeoutError
import ./support, ./support_ws

let big = repeat('x', 32 shl 20)   # more than any kernel buffers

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
      var th: Thread[ServerCtx]
      var port: int
      startHang(th, port)               # reads the head, then nothing
      let api = newNavi(config(read, total))
      let ms = timedOutAfter: discard api.post("http://127.0.0.1:" & $port & "/", body = big)
      check ms in 250 .. 3000
      api.close()
      joinThread(th)

  test "a WebSocket send should end likewise and close the WebSocket":
    for (read, total) in [(300, 0), (0, 500)]:
      var th: Thread[WsSrv]
      var port: int
      startWsLate(th, port)
      let api = newNavi(config(read, total))
      let ws = api.websocket("ws://127.0.0.1:" & $port & "/")
      let ms = timedOutAfter: ws.send(big)
      check ms in 250 .. 3000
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
