## Interop test: certificate verification on the h3 leg, against origins that each
## have exactly one thing wrong with their certificate (#481).
##
## The h3 leg cannot borrow the TCP suite's results. It verifies in separate C++ code
## and does so after the handshake (navi_h3_bind), so an unverified peer really does
## complete a QUIC handshake with navi, and the check is all that keeps the request
## from being sent. Each rejection is therefore asserted from both ends: navi raises
## `QuicTlsError` with the expected X509 code, and the origin saw one connection on
## which no stream was ever opened.
##
## Built three ways by verify.sh, which also starts the origins (verify_server.py):
##   nim c ...                -> h3Open          / navi (sync)
##   nim c -d:useAsync ...    -> openConnAsync   / navi/asyncdispatch
##   nim c -d:useChronos ...  -> openConnChronos / navi/chronos
##
## Modes (argv 1):
##   matrix                     every case in NAVI_H3V_CASES
##   store <case> <ok|code>     one verified exchange, trust from NAVI_H3V_CA (may be
##                              empty: the default store)
##   fallback <h2 to bad h3> <h2 to good h3>   the client, dispatching over Alt-Svc
## Prints `checks=<n>` at the end, which verify.sh adds up. -d:ssl -d:naviHttp3.
import std/[os, strutils]
when defined(useAsync):
  import navi/asyncdispatch
  import navi/backend/quic_async
  const backend = "asyncdispatch"
elif defined(useChronos):
  import pkg/chronos
  import navi/chronos
  import navi/backend/quic_chronos
  const backend = "chronos"
else:
  import navi
  import navi/backend/quic
  const backend = "sync"

const
  secret = "Bearer navi-h3-verify-secret"   # must never reach an unverified origin
  budgetMs = 10_000

type
  Case = object
    name: string
    host: string             # what the URL would name, and so what the peer must prove
    port: int
    code: int                # the X509 verify code a verifying client reports; 0 = OK
  Reply = tuple[status: int, body: string]

var
  passed = 0
  failures: seq[string]

proc exchange(c: Case, tls: TlsConfig): Reply =
  ## Open a connection as https://<c.host> and send one request carrying `secret`.
  let (host, port) = (c.host, c.port)
  let address = if host == "localhost": "127.0.0.1" else: host
  when defined(useAsync) or defined(useChronos):
    proc run(): Future[Reply] {.async.} =
      when defined(useAsync):
        let c = await openConnAsync(address, port, host, tls,
                                    connectMs = budgetMs)
      else:
        let c = await openConnChronos(address, port, host, tls,
                                      connectMs = budgetMs)
      let r = await c.requestOnConn("GET", "/", @[("authorization", secret)], "")
      await c.closeConn()
      return (r.status, r.body)
    waitFor run()
  else:
    let c = h3Open(address, port, sni = host, tls = tls,
                   connectMs = budgetMs)
    try:
      let r = c.request("GET", headers = [("authorization", secret)],
                        deadlineMs = budgetMs)
      (r.status, r.body)
    finally:
      c.close()

proc logLines(): seq[string] =
  readFile(getEnv("NAVI_H3V_LOG")).splitLines()

template seenByOrigin(body: untyped): seq[string] =
  ## Run `body`, then return what the origins logged about the ONE connection it
  ## made, up to and including its close, with the "<case> <conn> " prefix reduced to
  ## "<case> ". Fails if there was no connection, more than one, or no close.
  block:
    let before = logLines().len - 1          # the file ends in a newline
    body
    var events: seq[string]
    for _ in 1 .. 200:                       # the origin drains first; up to 10 s
      events = logLines()[before .. ^2]
      if events.len > 0 and " closed " in events[^1]: break
      os.sleep(50)
    doAssert events.len > 0, "the origin saw no connection"
    doAssert " closed " in events[^1], "the origin saw no close: " & $events
    var conn = ""
    for e in events.mitems:
      let f = e.split(' ', maxsplit = 2)
      if conn.len == 0: conn = f[1]
      doAssert f[1] == conn, "more than one connection was made: " & $events
      e = f[0] & " " & f[2]
    events

proc assertServed(events: seq[string], name, verb: string) =
  let want = name & " request method=" & verb & " authorization=" & secret
  doAssert want in events, "the origin did not log the request: " & $events

proc assertNothingSent(events: seq[string], name: string) =
  ## The connection was opened and closed, and no stream of any kind came between.
  doAssert events.len == 2 and events[0] == name & " open",
    "something reached the unverified origin: " & $events

proc x509Reason(msg: string): string =
  ## The verification part of an error message, without what asyncdispatch appends.
  const marker = "certificate verification failed: "
  for line in msg.splitLines:
    let at = line.find(marker)
    if at >= 0: return line[at .. ^1]

template check(name: string, body: untyped) =
  try:
    body
    inc passed
    echo "ok: ", name, " (", backend, ")"
  except CatchableError, AssertionDefect:
    failures.add name
    echo "FAIL: ", name, " (", backend, "): ", getCurrentExceptionMsg()

proc checkAccepted(c: Case, tls: TlsConfig) =
  var r: Reply
  let events = seenByOrigin: r = exchange(c, tls)
  doAssert r == (200, "case=" & c.name), "unexpected response: " & $r
  assertServed(events, c.name, "GET")

proc checkRejected(c: Case, tls: TlsConfig, code: int) =
  var outcome = ""
  let events = seenByOrigin:
    try:
      outcome = "accepted, status " & $exchange(c, tls).status
    except QuicTlsError as e:
      outcome = x509Reason(e.msg)
      if outcome.len == 0: outcome = "no X509 reason in: " & e.msg
    except CatchableError as e:
      outcome = "not a QuicTlsError: " & $e.name & ": " & e.msg
  doAssert outcome.startsWith("certificate verification failed: ") and
    outcome.endsWith(" (" & $code & ")"),
    "expected a rejection with X509 code " & $code & ", got: " & outcome &
    "; the origin saw " & $events
  assertNothingSent(events, c.name)

proc loadCases(): seq[Case] =
  for line in lines(getEnv("NAVI_H3V_CASES")):
    let f = line.splitWhitespace()
    result.add Case(name: f[0], host: f[1], port: parseInt(f[2]),
                    code: parseInt(f[3]))

proc findCase(name: string): Case =
  for c in loadCases():
    if c.name == name: return c
  raise newException(ValueError, "no such case: " & name)

proc runMatrix(ca: string) =
  for c in loadCases():
    # The control comes first: the origin works and the log sees a request when there
    # is one, so the silence asserted next means something. It also leaves a
    # non-verifying context cached in this process, which must not leak into the
    # verifying one.
    check c.name & ": served with verification off":
      checkAccepted(c, TlsConfig(caFile: ca, insecureSkipVerify: true))
    if c.code == 0:
      check c.name & ": served with verification on":
        checkAccepted(c, TlsConfig(caFile: ca))
    else:
      check c.name & ": refused with X509 code " & $c.code & ", nothing sent":
        checkRejected(c, TlsConfig(caFile: ca), c.code)

proc runStore(ca, name, want: string) =
  let c = findCase(name)
  let store = "SSL_CERT_FILE=" & getEnv("SSL_CERT_FILE", "(unset)").extractFilename &
              " caFile=" & (if ca.len > 0: ca.extractFilename else: "(unset)")
  if want == "ok":
    check store & ": served":
      checkAccepted(c, TlsConfig(caFile: ca))
  else:
    check store & ": refused with X509 code " & want & ", nothing sent":
      checkRejected(c, TlsConfig(caFile: ca), parseInt(want))

proc runFallback(ca, badUrl, goodUrl: string) =
  ## Each URL is an h2 origin with a valid certificate whose Alt-Svc names one of the
  ## h3 origins. POST, because only a failure known to precede the request may fall
  ## back for a method that is not idempotent.
  proc upgradeAttempt(url: string): tuple[first, second: string, status: int] =
    var cfg = initNaviConfig()
    cfg.tls.caFile = ca
    cfg.http = {H1, H2, H3}
    cfg.retry.limit = 0
    cfg.timeouts.total = budgetMs
    let api = newNavi(cfg)
    let headers = initHeaders([("authorization", secret)])
    when defined(useAsync) or defined(useChronos):
      let r1 = waitFor api.get(url)
      let r2 = waitFor api.post(url, body = "x", headers = headers)
      waitFor api.close()
    else:
      let r1 = api.get(url)
      let r2 = api.post(url, body = "x", headers = headers)
      api.close()
    (r1.httpVersion, r2.httpVersion, r2.status)

  check "Alt-Svc to a valid h3 origin: the POST goes over h3":
    var r: tuple[first, second: string, status: int]
    let events = seenByOrigin: r = upgradeAttempt(goodUrl)
    doAssert r == ("HTTP/2", "HTTP/3", 200), "unexpected exchange: " & $r
    assertServed(events, "valid", "POST")
  check "Alt-Svc to an expired h3 origin: the POST falls back to h2, nothing sent on h3":
    var r: tuple[first, second: string, status: int]
    let events = seenByOrigin: r = upgradeAttempt(badUrl)
    doAssert r == ("HTTP/2", "HTTP/2", 200), "unexpected exchange: " & $r
    assertNothingSent(events, "expired")

let ca = getEnv("NAVI_H3V_CA")
case paramStr(1)
of "matrix": runMatrix(ca)
of "store": runStore(ca, paramStr(2), paramStr(3))
of "fallback": runFallback(ca, paramStr(2), paramStr(3))
else: quit "unknown mode: " & paramStr(1)

if failures.len > 0:
  echo "NAVI HTTP/3 VERIFY FAILED (", backend, "): ", failures.len, " checks"
  quit 1
echo "checks=", passed
