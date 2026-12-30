import navi
import std/[monotimes, os, strutils, times]

template await(x: untyped): untyped = x
include ../ws_handshake.inc
include ./ends.inc

var cfg = initNaviConfig()
cfg.tls.verify = false          # self-signed test cert
cfg.http = {H3}                  # WebSocket over h3 Extended CONNECT (RFC 9220)
cfg.retry.limit = 0
let api = newNavi(cfg)
let port = getEnv("WS_PORT", "4433")
let ws = api.websocket("wss://127.0.0.1:" & port & "/chat")
ws.send("hello over h3 sync")
let msg = ws.receive()
doAssert msg.kind == wmText, "expected text, got " & $msg.kind
doAssert msg.data == "hello over h3 sync", "echo mismatch: [" & msg.data & "]"
# A queued frame must interrupt the pump thread's wait (navi_h3_enable_wake), not go
# out at the next QUIC timer, which on an idle connection is seconds away.
let start = getMonoTime()
for i in 1 .. 3:
  sleep(300)                     # let the connection go idle
  ws.send("again")
  doAssert ws.receive().data == "again"
let ms = (getMonoTime() - start).inMilliseconds
doAssert ms < 2000, "three echoes took " & $ms & " ms"
echo "H3_WS_SYNC_OK payload=", msg.data
ws.close(4321, "done")
checkHandshake(api, "wss://127.0.0.1:" & port)
checkEnds(api, "wss://127.0.0.1:" & port)
api.close()
