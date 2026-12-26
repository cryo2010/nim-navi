## A server that says its last words and closes the connection is heard over h3, however
## late the client reads: `stream()`, `request()` and a WebSocket, against duplex_server.py.
## Also here: an SSE stream whose server has gone quiet ends at `idleTimeoutMs`.
##
## Built three times: -d:client=sync, =async and =chronos.
import std/[os, options, strutils]

const client {.strdefine.} = "sync"
when client == "chronos":
  import pkg/chronos
  import navi/chronos
  template nap(ms: int): untyped = sleepAsync(ms.milliseconds)
elif client == "async":
  import navi/asyncdispatch
  template nap(ms: int): untyped = sleepAsync(ms)
else:
  import navi
  template await(x: untyped): untyped = x
  template nap(ms: int): untyped = sleep(ms)
  template waitFor(x: untyped) = x

const body = "one two " & repeat('x', 5000)

proc origin(): string = getEnv("NAVI_DUPLEX_H3")

proc h3(): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.http = {H1, H3}
  cfg.timeouts.total = 20_000
  cfg.prefixUrl = origin()
  newNavi(cfg)

template warm(): Navi =
  block:
    let api = h3()
    discard await api.get("/outcome/none")      # learn the Alt-Svc
    api

proc fds(): int =
  for _ in walkDir("/proc/self/fd"): inc result

template chat(): untyped =
  block:
    var cfg = initNaviConfig()
    cfg.tls.insecureSkipVerify = true
    cfg.http = {H3}
    newNavi(cfg).websocket(origin() & "/chat/" & client)

template scenarios() =
  for late in [0, 300]:
    block:                                      # a response that was cut off
      let api = warm()
      let sr = await api.stream(GET, "/words/" & client)
      doAssert sr.httpVersion == "HTTP/3"
      var got = await sr.readChunk()
      await nap(late)
      var why = ""
      try:
        while true:
          let c = await sr.readChunk()
          if c.len == 0: break
          got.add c
      except CatchableError as e: why = e.msg
      doAssert got == body, "late " & $late & ": " & $got.len & " bytes, then " & why
      doAssert why.len > 0, "a response without its end must not look complete"
      await sr.close()
      await api.close()
    block:                                      # one that was not
      let api = warm()
      let sr = await api.stream(GET, "/whole/" & client)
      var got = await sr.readChunk()
      await nap(late)
      while true:
        let c = await sr.readChunk()
        if c.len == 0: break
        got.add c
      doAssert got == body, $got.len
      doAssert sr.trailers["x-sum"] == "7"
      await sr.close()
      let r = await api.request(POST, "/whole/" & client, body = "x")
      doAssert r.httpVersion == "HTTP/3" and r.body == body, r.httpVersion & " " & $r.body.len
      await api.close()
    block:
      let api = warm()
      let r = await api.request(POST, "/brief/" & client, body = "x")
      doAssert r.httpVersion == "HTTP/3" and r.body == "ok", r.httpVersion & " " & r.body
      await api.close()
    block:                                      # a WebSocket
      let ws = await chat()
      var got: seq[string]
      while true:
        let m = await ws.receive()
        if m.kind == wmClose:
          doAssert int(m.closeCode) == 1001, $m.closeCode & " after " & $got
          break
        got.add m.data
        if got.len == 1: await nap(late)
      doAssert got == @["one", "two", "three"], $got
      await ws.close()
  echo client, ": last words are heard"

  when client != "sync":
    block:
      let api = warm()
      let s = await api.sse("/quiet/" & client, reconnect = false, idleTimeoutMs = 300)
      doAssert s.httpVersion == "HTTP/3"
      doAssert (await s.next()).get.data == "one"
      let last = s.next()
      for _ in 0 ..< 100:
        if last.finished: break
        await nap(20)
      doAssert last.finished, "a read of a quiet stream outlived idleTimeoutMs"
      try: doAssert (await last).isNone
      except CatchableError: discard
      await s.close()
      await api.close()
    echo client, ": a quiet SSE stream ends"

  proc abandon() {.async.} =
    let api = warm()
    let sr = await api.stream(GET, "/words/" & client)
    discard await sr.readChunk()
    await nap(200)                              # the connection is dead, the rest unread
    await api.close()
    let ws = await chat()
    discard await ws.receive()
    await nap(50)
  await abandon()
  GC_fullCollect()
  let before = fds()
  for _ in 0 ..< 15: await abandon()
  await nap(100)
  GC_fullCollect()
  doAssert fds() <= before + 2, "descriptors: " & $before & " -> " & $fds()
  echo client, ": an unread handle on a dead connection is not a leak"

when client == "sync":
  template async() {.pragma.}
  if paramCount() == 0: scenarios()
  else:
    # The server's whole process is gone by the time the client, busy with its upload,
    # looks: its own datagrams bounce, but what the server sent before is still there.
    let api = warm()
    var n = 0
    let sr = api.stream(POST, "/gone/sync", body = proc (): string =
      inc n
      if n == 2: sleep(500)
      if n < 40: result = repeat('y', 20_000))
    var got = ""
    while true:
      let c = sr.readChunk()
      if c.len == 0: break
      got.add c
    doAssert got == body, $got.len
    sr.close()
    echo "sync: heard although the server is gone"
else:
  proc main() {.async.} = scenarios()
  waitFor main()
