## What becomes of a WebSocket send over h3 when the peer grants no room for it: it waits
## as it does over h1 and h2, bounded by the timeouts, and nothing piles up in memory.
## Also what bounds a `receive`, and that nothing is received or answered after a close.
## Against the /send/ paths of server.py, whose window is WS_WINDOW bytes. Built with
## -d:client=sync, =async and =chronos.
import std/[importutils, monotimes, os, strutils]
from std/times import inMilliseconds
const client {.strdefine.} = "sync"
when client == "chronos":
  import navi/chronos
  template nap(ms: int): untyped = sleepAsync(chronos.milliseconds(ms))
elif client == "async":
  import navi/asyncdispatch
  template nap(ms: int): untyped = sleepAsync(ms)
else:
  import navi
  template await(x: untyped): untyped = x
  template waitFor(x: untyped) = x
  template nap(ms: int): untyped = sleep(ms)
import navi/core/response as resp

const isSync = client == "sync"
const big = repeat('x', 4_000_000)
proc base(): string = "wss://127.0.0.1:" & getEnv("WS_PORT", "4433") & "/send/"

template scenario(name: string, body: untyped) =
  echo "  ", name
  block:
    when isSync: body
    else:
      proc run() {.async.} = body
      waitFor run()

proc newApi(read = 0, total = 0): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true            # a self-signed test certificate
  cfg.http = {H3}
  cfg.timeouts = default(typeof(cfg.timeouts))
  cfg.timeouts.read = read
  cfg.timeouts.total = total
  newNavi(cfg)

proc msSince(t: MonoTime): int = (getMonoTime() - t).inMilliseconds.int

template failure(x: untyped): ref CatchableError =
  ## The error that `x` raises.
  block:
    var e: ref CatchableError
    try: x
    except CatchableError as err: e = err
    doAssert e != nil, "no error"
    e

template ends(x: untyped, lo, hi: int): ref CatchableError =
  block:
    let t0 = getMonoTime()
    let e = failure(x)
    doAssert t0.msSince in lo .. hi, "after " & $t0.msSince & " ms: " & e.msg
    e

proc footprint(): int =
  ## Resident memory in KiB.
  for line in lines("/proc/self/status"):
    if line.startsWith("VmRSS:"): return line.splitWhitespace[1].parseInt

scenario "a small message goes out at once":
  let api = newApi(read = 5_000)
  let ws = await api.websocket(base() & "deaf")
  let t0 = getMonoTime()
  for i in 1 .. 20:
    await ws.send("hello")
    doAssert (await ws.receive()).data == "got 5"
  doAssert t0.msSince < 2_000, $t0.msSince & " ms for 20 messages"
  await ws.close()
  await api.close()

scenario "a send is over when it is out, not when the peer has said something":
  let api = newApi(read = 5_000)
  let ws = await api.websocket(base() & "frozen")
  await nap(400)
  var sending = 0
  for i in 1 .. 10:
    await nap(50)                              # (the connection is to be idle)
    let t0 = getMonoTime()
    await ws.send("hello")
    sending += t0.msSince
  doAssert sending < 100, $sending & " ms for 10 messages"
  for i in 1 .. 10: doAssert (await ws.receive()).data == "got 5"
  await ws.close()
  await api.close()

scenario "timeouts.read ends a send that the peer takes nothing of":
  let api = newApi(read = 400)
  let ws = await api.websocket(base() & "deaf")
  let e = ends(await ws.send(big), 350, 2_500)
  doAssert e of resp.TimeoutError and "write timed out" in e.msg, $e.name & " " & e.msg
  doAssert failure(await ws.send("x")) of IOError          # the WebSocket is over
  await ws.close()
  await api.close()

scenario "and a receive that nothing arrives for, with the WebSocket left open":
  let api = newApi(read = 300)
  let ws = await api.websocket(base() & "deaf")
  for _ in 1 .. 2:
    let e = ends((discard await ws.receive()), 250, 2_000)
    doAssert e of resp.TimeoutError and "read timed out" in e.msg, e.msg
  await ws.send("hello")
  doAssert (await ws.receive()).data == "got 5"
  await ws.close()
  await api.close()

scenario "a receive has that limit with a longer keepAlive as well":
  let api = newApi(read = 300)
  let ws = await api.websocket(base() & "deaf", keepAlive = 10_000)
  for _ in 1 .. 2:
    let e = ends((discard await ws.receive()), 250, 2_000)
    doAssert e of resp.TimeoutError and "read timed out" in e.msg, e.msg
  await ws.send("hello")
  doAssert (await ws.receive()).data == "got 5"
  await ws.close()
  await api.close()

scenario "what keeps the connection alive says nothing of the WebSocket":
  putEnv("NAVI_H3_KEEPALIVE_MS", "50")         # a QUIC PING, and its ACK
  let api = newApi()
  let ws = await api.websocket(base() & "deaf", keepAlive = 300)
  let e = ends((discard await ws.receive()), 500, 3_000)
  doAssert e of resp.TimeoutError and "keepalive timed out" in e.msg, e.msg
  await api.close()
  delEnv("NAVI_H3_KEEPALIVE_MS")

scenario "after a close nothing that had arrived is received or answered":
  let api = newApi(read = 5_000)
  let ws = await api.websocket(base() & "talk")
  doAssert (await ws.receive()).data == "news"
  await nap(300)
  await ws.close()
  for _ in 1 .. 2:
    let e = failure((discard await ws.receive()))
    doAssert e of IOError and "closed WebSocket" in e.msg, $e.name & " " & e.msg
  doAssert failure(await ws.send("x")) of IOError
  await ws.close()
  await api.close()

scenario "what arrived while nobody received is there at once":
  let api = newApi(read = 1_000)
  let ws = await api.websocket(base() & "count")
  await nap(3_000)
  let t0 = getMonoTime()
  for i in 0 ..< 600: doAssert (await ws.receive()).data == $i
  doAssert t0.msSince < 3_000, $t0.msSince & " ms"     # 5 ms each, on a busy machine
  await ws.close()
  await api.close()

scenario "timeouts.total ends a send too":
  let api = newApi(total = 700)
  let ws = await api.websocket(base() & "deaf")
  doAssert ends(await ws.send(big), 600, 2_500) of resp.TimeoutError
  await ws.close()
  await api.close()

scenario "a peer that takes its time gets it all":
  for path in ["late", "slow"]:
    let api = newApi(read = (if path == "slow": 700 else: 5_000))
    let ws = await api.websocket(base() & path)
    let t0 = getMonoTime()
    await ws.send(big)
    doAssert t0.msSince > 700, path & ": done after " & $t0.msSince & " ms"
    await ws.send("bye")
    doAssert (await ws.receive()).data == "got " & $big.len
    doAssert (await ws.receive()).data == "got 3"
    await ws.close()
    await api.close()

scenario "the end of the tunnel ends a send":
  for path in ["reset", "stop", "half", "bye"]:
    let api = newApi(total = 10_000)
    let ws = await api.websocket(base() & path)
    let e = ends(await ws.send(big), 200, 2_500)
    doAssert e of IOError and not (e of resp.TimeoutError), path & ": " & $e.name & " " & e.msg
    await ws.close()
    await api.close()

scenario "receive goes on beside it, and answers pings":
  let api = newApi(total = 10_000)
  let ws = await api.websocket(base() & "talk")
  when isSync:
    ws.ping(repeat('p', 100))
    # The pings are answered without room for the pongs.
    for i in 1 .. 100: ws.ping(repeat('p', 100))
  else:
    let sending = ws.send(big)
    let second = ws.send("behind it")
    await nap(100)
    doAssert not sending.finished
  let t0 = getMonoTime()
  for i in 1 .. 20: doAssert (await ws.receive()).data == "news"
  doAssert t0.msSince < 3_000
  when not isSync:
    doAssert not sending.finished and not second.finished
    let t1 = getMonoTime()
    await ws.close()                           # gives the peer a second
    doAssert t1.msSince in 700 .. 3_000, $t1.msSince
    doAssert ends(await sending, 0, 500) of IOError
    doAssert ends(await second, 0, 500) of IOError
  else: ws.close()
  await api.close()

scenario "pings that nobody reads the answers to are not answered without end":
  let api = newApi(read = 500)
  let ws = await api.websocket(base() & "pings")
  let before = (when defined(linux): footprint() else: 0)
  let e = ends((discard await ws.receive()), 300, 20_000)
  doAssert e of resp.TimeoutError, $e.name & " " & e.msg
  when defined(linux):
    doAssert footprint() - before < 40_000, $(footprint() - before) & " KiB more"
  await ws.close()
  await api.close()

when not isSync:
  scenario "abort ends a send, and a keepalive finds a dead peer behind one":
    let api = newApi()
    block:
      let ws = await api.websocket(base() & "deaf")
      let sending = ws.send(big)
      await nap(100)
      doAssert not sending.finished
      await ws.abort()
      doAssert ends(await sending, 0, 500) of IOError
    block:
      let ws = await api.websocket(base() & "deaf", keepAlive = 200)
      let sending = ws.send(big)
      doAssert ends((discard await ws.receive()), 350, 3_000) of resp.TimeoutError
      doAssert failure(await sending) of IOError
    await api.close()

  scenario "a keepalive leaves a peer alone that is slow to make room":
    let api = newApi()
    let ws = await api.websocket(base() & "slow", keepAlive = 400)
    let sending = ws.send(big)
    doAssert (await ws.receive()).data == "got " & $big.len
    await sending
    await ws.close()
    await api.close()

when defined(linux):
  scenario "messages do not pile up in memory":
    let api = newApi(total = 1_500)
    let ws = await api.websocket(base() & "deaf")
    let before = footprint()
    var sent = 0
    let chunk = repeat('y', 60_000)
    try:
      while sent < 200_000_000:
        await ws.send(chunk)
        sent += chunk.len
    except resp.TimeoutError: discard
    doAssert sent < 1_000_000, $sent & " bytes sent to a peer that took 64 KiB"
    doAssert footprint() - before < 20_000, $(footprint() - before) & " KiB more"
    await ws.close()
    await api.close()

echo "WS_H3_BACKPRESSURE_OK ", client
