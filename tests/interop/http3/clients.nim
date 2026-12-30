## `include`d by handles_test.nim and hostile_test.nim: one client of each kind behind the
## same names, for an origin on NAVI_H3_HANDLES_PORT that logs to NAVI_H3_HANDLES_LOG.
import std/[importutils, monotimes, options, os, strutils]
from std/posix import kill, Pid, SIGCONT, SIGSTOP
from std/times import inMilliseconds
when defined(useAsync):
  import navi/asyncdispatch
elif defined(useChronos):
  import navi/chronos
else:
  import navi
import navi/core/[altsvc, cancel]
import navi/core/response as naviresp
from navi/backend/quic import QuicError, QuicSubmittedError

const isSync = not defined(useAsync) and not defined(useChronos)
let port = parseInt(getEnv("NAVI_H3_HANDLES_PORT", "0"))
let origin = "https://localhost:" & $port
let twoWay = "https://localhost:" & $(port + 1)    # over TCP as well

proc seen(what: string): int = readFile(getEnv("NAVI_H3_HANDLES_LOG")).count(what & "\n")

when isSync:
  proc pause(ms: int) = os.sleep(ms)
  template now(x: untyped): untyped = x
elif defined(useChronos):
  proc pause(ms: int) = waitFor sleepAsync(chronos.milliseconds(ms))
  template now(x: untyped): untyped = waitFor x
else:
  proc pause(ms: int) = waitFor sleepAsync(ms)
  template now(x: untyped): untyped = waitFor x

template waitUntil(cond: untyped, ms = 5000): bool =
  block:
    var ok = false
    for _ in 1 .. ms div 10:
      ok = cond
      if ok: break
      pause(10)
    ok

proc client(total = 0, http = {H1, H2, H3}, read = 0, via = port, idle = 0): Navi =
  ## One that knows the origin's h3 endpoint, `via` which port it is to be reached. Nothing
  ## listens on the TCP port of `origin`, so that falling back to h2 shows as an error.
  var cfg = initNaviConfig()
  cfg.tls.caFile = getEnv("NAVI_H3_CA")
  cfg.http = http
  cfg.retry.limit = 0
  cfg.timeouts = default(typeof(cfg.timeouts))
  cfg.timeouts.total = total
  cfg.timeouts.read = read
  cfg.idleConnTimeout = idle
  result = newNavi(cfg)
  privateAccess(typeof(result[]))
  for p in [port, port + 1]:
    result.altSvc.record("https", "localhost", p, "h3=\":" & $via & "\"; ma=600")

proc served(api: Navi, path: string) =
  let r = now api.get(origin & path)
  doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok"), $r.httpVersion & " " & r.body

template timed(body: untyped): int64 =
  block:
    let t0 = getMonoTime()
    body
    (getMonoTime() - t0).inMilliseconds

when not isSync:
  proc failure[T](fut: Future[T], ms = 5000): ref CatchableError =
    doAssert waitUntil(fut.finished, ms), "still running"
    try:
      when T is void: waitFor fut
      else: discard waitFor fut
    except CatchableError as e: return e

  proc must[E](e: ref CatchableError, want: typedesc[E], what: string) =
    doAssert e != nil, what & ": it succeeded"
    doAssert e of E, what & ": " & $e.name & ": " & e.msg
