## What becomes of the requests on a client's HTTP/2 connections, on both async clients
## (`-d:useChronos`). Driven by h2_mux.sh, against h2_mux_server.py.
import std/[os, sequtils, strutils]
when defined(useChronos):
  import navi/chronos
  proc pause(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))
else:
  import navi/asyncdispatch
  proc pause(ms: int): Future[void] = sleepAsync(ms)


proc address(path: string): string = getEnv("NAVI_H2_ADDR") & path

proc newClient(): Navi =
  var c = initNaviConfig()
  c.tls.caFile = getEnv("NAVI_H2_CA")
  c.http = {H2}
  newNavi(c)

proc logged(line: string): int = readFile(getEnv("NAVI_H2_LOG")).splitLines.countIt(it == line)

template comesTrue(what: untyped): bool =
  ## Whether `what` holds before long, however slow the machine is.
  var tries = 0
  while tries < 1000 and not what:
    await pause(10)
    inc tries
  what

proc outcome(asked: Future[Response]): Future[string] {.async.} =
  try: result = $(await asked).status
  except CatchableError as e: result = $e.name

proc early() {.async.} =
  ## A POST that is answered before its body is out, and then cut off, has been processed.
  let api = newClient()
  let r = await api.post("https://" & address("/early"), body = repeat('x', 24 shl 20))
  doAssert r.status == 200 and r.body == "early", $r.status
  await pause(700)
  doAssert logged("processed /early") == 1
  await api.close()
  echo "ok: an early answer is returned, and the request is sent once"

proc closing(path: string) {.async.} =
  ## Two requests are under way on a connection that takes no new ones, because the server
  ## refused one on it or sent a GOAWAY. `close` ends them as well.
  let api = newClient()
  let begun = logged("processed /hold")
  let held = [outcome(api.get("https://" & address("/hold"))),
              outcome(api.get("https://" & address("/hold")))]
  doAssert comesTrue(logged("processed /hold") == begun + 2)
  doAssert (await api.get("https://" & address(path))).status == 200
  await pause(50)
  doAssert (await api.get("https://" & address("/refuse"))).status == 200
  let before = logged("closed")
  await api.close()
  for h in held:
    doAssert comesTrue(h.finished), path & ": a request outlived the client"
    doAssert (await h) == "ClientClosedError"
  doAssert comesTrue(logged("closed") == before + 2), path & ": " & $(logged("closed") - before)
  echo "ok: close ends the connections that ", path, " left behind"

when defined(useChronos):
  proc cancelledClose() {.async.} =
    ## The peer reads nothing until it is told to, so `close` waits for its goodbye when it
    ## is cancelled.
    let api = newClient()
    let reads = getEnv("NAVI_H2_LOG") & ".reads"
    removeFile(reads)
    let before = logged("closed")
    for _ in 1 .. 5:
      let ws = await api.websocket("wss://" & address("/ws"))
      let sending = ws.send(repeat('x', 24 shl 20))
      await pause(100)
      let closing = ws.close()
      doAssert not closing.finished
      closing.cancelSoon()
      doAssert comesTrue(closing.finished)
      try: await sending
      except CatchableError: discard
    writeFile(reads, "")
    doAssert comesTrue(logged("closed") == before + 5), $(logged("closed") - before)
    await api.close()
    echo "ok: a cancelled close still closes the connection"

waitFor early()
waitFor closing("/refuse")
waitFor closing("/last")
when defined(useChronos): waitFor cancelledClose()
