## Connections through an https:// proxy under Valgrind, run by
## `https_proxy.sh leaks`: every way one can end, successful or not, must free both
## TLS sessions, the contexts and the socket. Built three ways, like https_proxy.nim.
import std/[os, strutils]
when defined(useChronos):
  import navi/chronos
  const backend = "chronos"
elif defined(useAsync):
  import navi/asyncdispatch
  const backend = "asyncdispatch"
else:
  import navi
  template await(x: untyped): untyped = x
  const backend = "sync"

proc port(name: string): string = getEnv("NAVI_HP_" & name)

template runAll() =
  template attempt(via, url: string, connectMs: int, wantOk: bool) =
    block:
      var cfg = initNaviConfig()
      cfg.proxy = "https://us%20er:p%40ss%3Aw%2Frd@localhost:" & port(via)
      cfg.tls.caFile = getEnv("NAVI_HP_PKI") / "ca.crt"
      cfg.throwHttpErrors = false
      cfg.retry.limit = 0
      cfg.timeouts.connect = connectMs
      let api = newNavi(cfg)
      var ok = false
      try: ok = (await api.get(url)).status == 200
      except CatchableError: discard
      await api.close()
      doAssert ok == wantOk, via & " " & url & ": " & $ok

  let
    origin = "https://127.0.0.1:" & port("ORIGIN") & "/"
    slow = 60_000                          # Valgrind is slow; these must not time out
  for _ in 1 .. parseInt(getEnv("NAVI_HP_ITERS", "5")):
    attempt("PROXY", origin, slow, true)
    attempt("PROXY", "https://127.0.0.1:" & port("ORIGIN_H2") & "/", slow, true)
    attempt("PROXY", "http://target.invalid/", slow, true)
    attempt("EXPIRED", origin, slow, false)       # refused at the proxy ...
    attempt("DENY", origin, slow, false)
    attempt("EOF", origin, slow, false)
    attempt("JUNK", origin, slow, false)          # ... in the tunnel set-up ...
    attempt("PROXY", "https://127.0.0.1:" & port("ORIGIN_BAD") & "/", slow, false)
    attempt("PROXY", "https://127.0.0.1:" & port("ORIGIN_EXPIRED") & "/", slow, false)
    attempt("CUT", origin & "until-close", slow, false)
  for server in ["STALL_TLS", "STALL_CONNECT", "STALL_INNER"]:
    attempt(server, origin, 3000, false)          # ... and given up on half way
  block:
    var cfg = initNaviConfig()
    cfg.proxy = "https://us%20er:p%40ss%3Aw%2Frd@localhost:" & port("PROXY")
    cfg.tls.caFile = getEnv("NAVI_HP_PKI") / "ca.crt"
    let api = newNavi(cfg)
    let ws = await api.websocket("wss://127.0.0.1:" & port("ORIGIN") & "/ws")
    await ws.send("ping")
    doAssert (await ws.receive()).data == "ping"
    await ws.close()
    await api.close()
  when backend != "sync":
    proc pause(ms: int): Future[void] =
      sleepAsync(when backend == "chronos": ms.milliseconds else: ms)
    # The client closed half way through a connect, which must not use the TLS context
    # that goes with it, nor build another.
    for server in ["STALL_TLS", "STALL_CONNECT", "STALL_INNER"]:
      var cfg = initNaviConfig()
      cfg.proxy = "https://us%20er:p%40ss%3Aw%2Frd@localhost:" & port(server)
      cfg.tls.caFile = getEnv("NAVI_HP_PKI") / "ca.crt"
      let api = newNavi(cfg)
      let ws = api.websocket("wss://127.0.0.1:" & port("ORIGIN") & "/ws")
      await pause(1500)
      doAssert not ws.finished, server
      await api.close()
      var closed = false
      try: discard await ws
      except ClientClosedError: closed = true
      doAssert closed, server
    # An abandoned connect settles in the background; let it.
    await pause(500)
  echo "ok: ", backend

when defined(useChronos) or defined(useAsync):
  proc main() {.async.} = runAll()
  waitFor main()
else:
  proc main() = runAll()
  main()
GC_fullCollect()   # whatever is only waiting for the cycle collector is no leak
