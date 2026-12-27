## A peer that stops reading must not hold an upload or a WebSocket send for longer
## than the configured timeouts, on a plain, a TLS and a TLS-in-TLS connection; one that
## reads slowly but steadily must not be mistaken for it. Driven by send_stall.sh.

import std/[macros, os, strutils, times, monotimes]
when defined(naviStallAsync):
  import navi/asyncdispatch
  const label = "asyncdispatch"
elif defined(naviStallChronos):
  import navi/chronos
  const label = "chronos"
else:
  import navi
  const label = "sync"
import navi/core/response
import navi/proto/ws

const isAsync = defined(naviStallAsync) or defined(naviStallChronos)
when not isAsync:
  template await(x: untyped): untyped = x

let
  base = getEnv("NAVI_STALL_BASE").parseInt
  ca = getEnv("NAVI_STALL_CA")
  log = getEnv("NAVI_STALL_LOG")

const
  readMs = 400
  totalMs = 900
  slack = 1600          # on top of the bound: scheduling, close_notify, FIN waits
var checks, failures: int
var lastMsg: string        # of the latest timeout, for the failure text

type
  Net = enum plain, tls, proxied
  Peer = enum stalls, slow

proc accepts(offset: int): int =
  ("\n" & readFile(log)).count("\n" & $offset & "\n", overlapping = true)

proc verdict(name: string, ok: bool, detail: string) =
  inc checks
  if not ok:
    inc failures
    echo "FAIL [", label, "] ", name, ": ", detail, " (", lastMsg, ")"

proc client(net: Net, h2: bool, read, total: int): Navi =
  var c = initNaviConfig()
  c.tls.caFile = ca
  c.http = if h2: {H2} else: {H1}
  c.timeouts = default(typeof(c.timeouts))
  c.timeouts.read = read
  c.timeouts.total = total
  c.retry.limit = 0
  if net == proxied: c.proxy = "https://127.0.0.1:" & $(base + 6)
  newNavi(c)

template measure(ms: var int, err: var string, body: untyped) =
  let t = getMonoTime()
  try: body
  except TimeoutError as e: err = (if "timed out" in e.msg: "timeout" else: e.msg); lastMsg = e.msg.splitLines[0]
  except CatchableError as e: err = $e.name & ": " & e.msg.splitLines[0]
  ms = int((getMonoTime() - t).inMilliseconds)

proc bounded(name: string, ms, limit: int, err: string) =
  let said = if limit == readMs: "write timed out after " & $readMs else: "request timed out"
  verdict(name, err == "timeout" and said in lastMsg and ms in limit - 50 .. limit + slack,
          "got '" & err & "' after " & $ms & " ms, wanted '" & said & "' after " & $limit)

when defined(naviStallChronos):
  proc sleepFor(ms: int): Future[void] {.async.} = await sleepAsync(chronos.milliseconds(ms))
elif isAsync:
  proc sleepFor(ms: int): Future[void] = sleepAsync(ms)
else:
  proc sleepFor(ms: int) = sleep(ms)

macro maybeAsync(p: untyped): untyped =
  ## `async`, or for the sync client the plain proc.
  result = p
  when isAsync: result = newCall(ident"async", p)
  else: result.params[0] = newEmptyNode()

let body = repeat('x', 24 shl 20)      # more than any kernel buffers

proc runUpload(net: Net, h2: bool, peer: Peer, read, total: int): Future[void] {.maybeAsync.} =
  let port = (if net == plain: 0 else: 2) + ord(peer)
  let url = (if net == plain: "http" else: "https") & "://127.0.0.1:" & $(base + port) & "/up"
  let name = $net & (if h2: " h2" else: " h1") & " upload, " & $peer &
             ", read=" & $read & " total=" & $total
  let api = client(net, h2, read, total)
  let before = accepts(port)
  var ms: int
  var err: string
  var status = 0
  measure(ms, err): status = (await api.post(url, body = body)).status
  if peer == slow:
    verdict(name, err == "" and status == 200 and ms > 3 * readMs,
            "got '" & err & "', status " & $status & " after " & $ms & " ms")
  else:
    bounded(name, ms, if read > 0: read else: total, err)
    verdict(name & ", sent once", accepts(port) == before + 1, "it was sent again")
  await api.close()

proc runPooled(net: Net, h2: bool): Future[void] {.maybeAsync.} =
  ## A replay of what timed out on a pooled connection must share its deadline.
  let port = if net == plain: 0 else: 2
  let url = (if net == plain: "http" else: "https") & "://127.0.0.1:" & $(base + port) & "/up"
  let api = client(net, h2, 0, totalMs)
  discard await api.get(url)
  var ms: int
  var err: string
  measure(ms, err): discard await api.put(url, body = body)
  verdict($net & (if h2: " h2" else: " h1") & " upload on a pooled connection",
          err == "timeout" and ms in totalMs - 50 .. totalMs * 2 - 200,
          "got '" & err & "' after " & $ms & " ms")
  await api.close()

proc runCancelled(net: Net): Future[void] {.maybeAsync.} =
  ## An upload that is given up half way must leave the h2 connection usable: the
  ## frame it was in goes out whole, so the other streams never notice.
  when isAsync:
    let url = "https://127.0.0.1:" & $(base + 2 + ord(slow)) & "/up"
    # What the proxy still holds when the last write is done has to drain within the read
    # limit too, and only the proxy sees that go.
    for read in [0, if net == proxied: 5 * readMs else: readMs]:
      let api = client(net, true, read, 0)
      discard await api.get(url)
      let before = accepts(2 + ord(slow))
      let token = newCancelToken()
      let up = api.post(url, body = body, cancel = token)
      await sleepFor(300)
      token.cancel()
      var ms: int
      var err: string
      measure(ms, err): discard await up
      verdict($net & " h2 upload cancelled, read=" & $read,
              err.startsWith("RequestCancelledError") and ms < 300, err & " " & $ms)
      err = ""
      var status = 0
      var other: seq[string]      # what is still queued must not be memory freed since
      for i in 1 .. 60: other.add repeat('Z', (3 shl 20) + i * 4096)
      measure(ms, err): status = (await api.get(url)).status
      verdict($net & " h2 request after it, read=" & $read,
              status == 200 and other.len == 60 and accepts(2 + ord(slow)) == before,
              err & " " & $status & " after " & $ms & " ms")
      await api.close()

proc runWs(net: Net, h2: bool, peer: Peer, read, total: int): Future[void] {.maybeAsync.} =
  let port = (if net == plain: 0 elif h2: 4 else: 2) + ord(peer)
  let url = (if net == plain: "ws" else: "wss") & "://127.0.0.1:" & $(base + port) & "/ws"
  let name = $net & (if h2: " h2" else: " h1") & " websocket, " & $peer &
             ", read=" & $read & " total=" & $total
  let api = client(net, h2, read, total)
  var ms: int
  var err: string
  let sock = await api.websocket(url)
  if peer == stalls:
    if total > 0: await sleepFor(totalMs + 100)     # `total` is per send, not for its life
    measure(ms, err): await sock.send(body)
    bounded(name, ms, if read > 0: read else: total, err)
    var again: string
    measure(ms, again): await sock.send("x")
    verdict(name & ", send after it", "closed WebSocket" in again and ms < 100, again)
    again = ""
    measure(ms, again): await sock.close()
    verdict(name & ", close after it", again == "" and ms < 100, again & " " & $ms)
  else:
    var got: string
    measure(ms, err):
      when isAsync:
        # Not awaited one by one: the later frames must queue behind the big one.
        let a = sock.send(body)
        let b = sock.ping("p")
        let c = sock.send("end")
        await a
        await b
        await c
      else:
        sock.send(body)
        sock.ping("p")
        sock.send("end")
      got = (await sock.receive()).data
    verdict(name, err == "" and got == "81:" & $body.len & ",89:p,81:end" and ms > 3 * readMs,
            "got '" & err & "' '" & got & "' after " & $ms & " ms")
    await sock.close()
  await api.close()

proc runWsLife(net: Net, h2: bool): Future[void] {.maybeAsync.} =
  ## `total` bounds the open and each send, not how long the WebSocket may live.
  let port = (if net == plain: 0 elif h2: 4 else: 2) + ord(slow)
  let api = client(net, h2, 0, totalMs)
  let sock = await api.websocket((if net == plain: "ws" else: "wss") & "://127.0.0.1:" &
                                 $(base + port) & "/ws")
  await sleepFor(totalMs + 100)
  var ms: int
  var err, got: string
  measure(ms, err):
    await sock.send("end")
    got = (await sock.receive()).data
  verdict($net & (if h2: " h2" else: " h1") & " websocket older than total",
          got == "81:end", err & " " & got)
  await sock.close()
  await api.close()

proc main(): Future[void] {.maybeAsync.} =
  for net in Net:
    for h2 in [false, true]:
      if h2 and net == plain: continue
      for (peer, read, total) in [(stalls, readMs, 0), (stalls, 0, totalMs), (slow, readMs, 0)]:
        await runUpload(net, h2, peer, read, total)
        await runWs(net, h2, peer, read, total)
      await runPooled(net, h2)
      await runWsLife(net, h2)
      if h2: await runCancelled(net)

when isAsync: waitFor main() else: main()
echo "send_stall [", label, "]: ", checks - failures, " passed, ", failures, " failed"
if failures > 0 or checks != (if isAsync: 78 else: 70): quit 1
