## Interop test: certificate verification on the h3 leg, against origins that each
## have exactly one thing wrong with their certificate (#481).
##
## The h3 leg cannot borrow the TCP suite's results. It verifies in separate C++ code
## and does so after the handshake (navi_h3_bind), so an unverified peer really does
## complete a QUIC handshake with navi, and the check is all that keeps the request
## from being sent. Each rejection is therefore asserted from both ends: navi raises
## `QuicTlsError` with the expected X509 code, and the origin saw one connection on
## which the client's side of the handshake never ended, no stream was ever opened, and
## the close carried the TLS alert for that defect (#484).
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
##   addresses                  a host with several addresses, some of them dead (#484)
##   fallback <h2 to bad h3> <h2 to good h3> <h2 to h3 on ::1> <h2 to h3 on 127.0.0.1>
##                              the client, dispatching over Alt-Svc
## Prints `checks=<n>` at the end, which verify.sh adds up. -d:ssl -d:naviHttp3.
import std/[monotimes, nativesockets, net, os, strutils, tables]
from std/times import inMilliseconds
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
  promptMs = 5_000         # well inside budgetMs: something did not wait for it
  alertExpired = 45
  alertCertUnknown = 46    # what a refused pin or verify callback reports

type
  Case = object
    name: string
    host: string             # what the URL would name, and so what the peer must prove
    port: int
    code: int                # the X509 verify code a verifying client reports; 0 = OK
    alert: int               # the TLS alert the origin is then sent
  Reply = tuple[status: int, body: string]

var
  passed = 0
  failures: seq[string]

proc exchange(ips: seq[string], port: int, host: string, tls: TlsConfig,
              connectMs = budgetMs): Reply =
  ## Open a connection as https://<host> to whichever of `ips` works, and send one
  ## request carrying `secret`.
  when defined(useAsync) or defined(useChronos):
    proc run(): Future[Reply] {.async.} =
      when defined(useAsync):
        let c = await openConnAcrossAsync(ips, port, host, tls, connectMs = connectMs)
      else:
        let c = await openConnAcrossChronos(ips, port, host, tls, connectMs = connectMs)
      let r = await c.requestOnConn("GET", "/", @[("authorization", secret)], "")
      await c.closeConn()
      return (r.status, r.body)
    waitFor run()
  else:
    let c = h3OpenAcross(ips, port, host, tls, connectMs = connectMs)
    try:
      let r = c.request("GET", headers = [("authorization", secret)],
                        deadlineMs = budgetMs)
      (r.status, r.body)
    finally:
      c.close()

proc exchange(c: Case, tls: TlsConfig): Reply =
  let address = if c.host == "localhost": "127.0.0.1" else: c.host
  exchange(@[address], c.port, c.host, tls)

proc logLines(): seq[string] =
  readFile(getEnv("NAVI_H3V_LOG")).splitLines()

proc collect(before, connections: int): Table[string, seq[string]] =
  var closed = 0
  for _ in 1 .. 200:                       # the origin drains first; up to 10 s
    result.clear()
    closed = 0
    var conns: Table[string, string]
    var opened: seq[string]
    for line in logLines()[before .. ^2]:
      let f = line.split(' ', maxsplit = 2)
      if f[2] == "open": opened.add f[1]
      elif f[1] notin opened: continue   # the end of an earlier check's connection
      doAssert conns.mgetOrPut(f[0], f[1]) == f[1], "more than one connection to " & f[0]
      result.mgetOrPut(f[0], @[]).add f[2]
      if f[2].startsWith("closed "): inc closed
    if closed >= connections: break
    os.sleep(50)
  doAssert closed == connections and result.len == connections,
    "expected " & $connections & " connections, all closed; the origins saw " & $result

proc collectOne(before: int, name: string): seq[string] =
  let seen = collect(before, 1)
  doAssert name in seen, "the connection went elsewhere: " & $seen
  seen[name]

template seenByOrigins(connections: int, body: untyped): Table[string, seq[string]] =
  ## Run `body`, then return what each origin logged about the ONE connection made to it,
  ## up to and including its close, without the "<case> <conn> " prefix. Fails unless
  ## there were `connections` connections in all, at most one per origin, all closed.
  block:
    let before = logLines().len - 1          # the file ends in a newline
    body
    collect(before, connections)

template seenByOrigin(name: string, body: untyped): seq[string] =
  ## What the origin `name` logged about the only connection `body` made to any origin.
  block:
    let before = logLines().len - 1
    body
    collectOne(before, name)

proc assertServed(events: seq[string], verb, authority: string) =
  let want = "request method=" & verb & " authority=" & authority &
             " authorization=" & secret
  doAssert want in events, "the origin did not log " & want & ": " & $events

proc assertRefused(events: seq[string], alert: int) =
  ## The origin's connection was closed with `alert`, and it was sent nothing else: not
  ## even the end of the handshake, where a client certificate would have been.
  doAssert events == @["open", "closed error_code=0x" & toHex(0x100 + alert, 3).toLowerAscii],
    "expected only a close with TLS alert " & $alert & ", the origin saw: " & $events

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
    os.sleep(500)    # what it left in flight is logged now, not during the next check

proc authority(c: Case): string =
  (if ':' in c.host: "[" & c.host & "]" else: c.host) & ":" & $c.port

proc checkAccepted(c: Case, tls: TlsConfig) =
  var r: Reply
  let events = seenByOrigin(c.name): r = exchange(c, tls)
  doAssert r == (200, "case=" & c.name), "unexpected response: " & $r
  assertServed(events, "GET", c.authority)

template outcomeOf(body: untyped): string =
  ## How `body`, which returns a Reply, failed: "x509 <code>", or the error.
  block:
    var outcome = ""
    try:
      outcome = "accepted: " & $body
    except QuicTlsError as e:
      outcome = x509Reason(e.msg)
      let at = outcome.rfind(" (")
      outcome = if at >= 0: "x509 " & outcome[at + 2 .. ^2]
                else: "no X509 reason in: " & e.msg
    except CatchableError as e:
      outcome = $e.name & ": " & e.msg
    outcome

proc checkRejected(c: Case, tls: TlsConfig, code, alert: int) =
  var outcome = ""
  let events = seenByOrigin(c.name): outcome = outcomeOf exchange(c, tls)
  doAssert outcome == "x509 " & $code, "expected a rejection with X509 code " & $code &
    ", got: " & outcome & "; the origin saw " & $events
  assertRefused(events, alert)

proc loadCases(): seq[Case] =
  for line in lines(getEnv("NAVI_H3V_CASES")):
    let f = line.splitWhitespace()
    result.add Case(name: f[0], host: f[1], port: parseInt(f[2]),
                    code: parseInt(f[3]), alert: parseInt(f[4]))

proc findCase(name: string): Case =
  for c in loadCases():
    if c.name == name: return c
  raise newException(ValueError, "no such case: " & name)

proc runMatrix(ca: string) =
  for c in loadCases():
    if c.code < 0: continue                  # not part of the matrix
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
        checkRejected(c, TlsConfig(caFile: ca), c.code, c.alert)

  # What navi refuses for a reason of its own also ends in an alert.
  let valid = findCase("valid")
  check "wrong SPKI pin: refused, nothing sent":
    var outcome = ""
    let events = seenByOrigin("valid"):
      outcome = outcomeOf exchange(valid, TlsConfig(caFile: ca, pinnedKeys: @["AAAA"]))
    doAssert "does not match any pin" in outcome, outcome
    assertRefused(events, alertCertUnknown)
  check "verify callback says no: refused, nothing sent":
    var outcome = ""
    let events = seenByOrigin("valid"):
      outcome = outcomeOf exchange(valid, TlsConfig(caFile: ca,
        verifyCallback: proc(der: string): bool = false))
    doAssert "verify callback rejected" in outcome, outcome
    assertRefused(events, alertCertUnknown)
  # OpenSSL refuses these during the handshake, whether or not navi verifies.
  for (name, alert) in {"nocert": 50, "badsig": 51}:
    for skip in [false, true]:
      check name & ": refused in the handshake, nothing sent, insecureSkipVerify=" & $skip:
        var outcome = ""
        let events = seenByOrigin(name):
          outcome = outcomeOf exchange(findCase(name),
                                       TlsConfig(caFile: ca, insecureSkipVerify: skip))
        doAssert outcome.startsWith("QuicError: ") and "ERR_CRYPTO" in outcome, outcome
        assertRefused(events, alert)

proc runStore(ca, name, want: string) =
  let c = findCase(name)
  let store = "SSL_CERT_FILE=" & getEnv("SSL_CERT_FILE", "(unset)").extractFilename &
              " caFile=" & (if ca.len > 0: ca.extractFilename else: "(unset)")
  if want == "ok":
    check store & ": served":
      checkAccepted(c, TlsConfig(caFile: ca))
  else:
    check store & ": refused with X509 code " & want & ", nothing sent":
      checkRejected(c, TlsConfig(caFile: ca), parseInt(want), 48)   # unknown_ca

proc silentSocket(address: string, port: int): SocketHandle =
  ## A UDP socket that is never read: datagrams sent to it disappear, as they do in a
  ## network that drops UDP. (An address nothing is bound to refuses them instead.)
  let ai = getAddrInfo(address, Port(port), AF_UNSPEC, SOCK_DGRAM, IPPROTO_UDP)
  defer: freeAddrInfo(ai)
  result = createNativeSocket(ai.ai_family, ai.ai_socktype, ai.ai_protocol)
  doAssert bindAddr(result, ai.ai_addr, SockLen(ai.ai_addrlen)) == 0, osErrorMsg(osLastError())

proc openFds(): int =
  for _ in walkDir("/proc/self/fd"): inc result

proc runAddresses(ca: string) =
  ## One host, "localhost", whose addresses behave differently. All on one port, which is
  ## the point: only the address tells them apart.
  const
    expired = "127.0.0.2"
    valid = "127.0.0.3"
    slow = "127.0.0.4"
    silent = "127.0.0.5"
    silent2 = "127.0.0.6"
    refused = "127.0.0.7"           # nothing is bound here
    refused2 = "127.0.0.8"
    valid6 = "::1"
  let port = findCase("addr-valid").port
  let auth = "localhost:" & $port
  let tls = TlsConfig(caFile: ca)
  let holes = [silentSocket(silent, port), silentSocket(silent2, port)]
  defer:
    for h in holes: close(h)

  template timed(body: untyped): int =
    block:
      let t0 = getMonoTime()
      body
      int((getMonoTime() - t0).inMilliseconds)

  proc checkServed(ips: seq[string], by: string, tls = tls, connectMs = budgetMs) =
    ## Only the origin `by` hears from the client, and is served without a long wait.
    var r: Reply
    var ms = 0
    let events = seenByOrigin(by):
      ms = timed: r = exchange(ips, port, "localhost", tls, connectMs)
    doAssert r == (200, "case=" & by), "unexpected response: " & $r
    doAssert ms < promptMs, "took " & $ms & " ms"
    assertServed(events, "GET", auth)

  # Everything once before counting descriptors: event loops and library globals.
  discard seenByOrigin("addr-valid"):
    discard exchange(@[valid], port, "localhost", tls)
  let fds = openFds()

  for dead in [silent, refused]:
    let what = if dead == silent: "silent" else: "refusing"
    check what & " address, then a good one: served by the good one":
      checkServed(@[dead, valid], "addr-valid")
    check "expired certificate, then a " & what & " address: the rejection is reported":
      var outcome = ""
      let events = seenByOrigin("addr-expired"):
        outcome = outcomeOf exchange(@[expired, dead], port, "localhost", tls, 1500)
      doAssert outcome == "x509 10", outcome
      assertRefused(events, alertExpired)
    check "a " & what & " address, then an expired certificate: the rejection is reported":
      var outcome = ""
      let events = seenByOrigin("addr-expired"):
        outcome = outcomeOf exchange(@[dead, expired], port, "localhost", tls, 1500)
      doAssert outcome == "x509 10", outcome
      assertRefused(events, alertExpired)
  check "silent IPv4 address, then a good IPv6 one: served by the good one":
    checkServed(@[silent, valid6], "addr-valid6")
  check "two silent addresses and a refusing one, then a good one: served":
    checkServed(@[silent, silent2, refused, valid], "addr-valid")
  check "a slow address keeps the whole budget: served by it":
    # Two round trips of 400 ms: more than an equal share of the budget.
    checkServed(@[slow, silent], "addr-slow", connectMs = 1500)

  check "two silent addresses: a timeout, at the deadline":
    var outcome = ""
    let ms = timed:
      outcome = outcomeOf exchange(@[silent, silent2], port, "localhost", tls, 1000)
    doAssert outcome.startsWith("QuicError: "), outcome
    doAssert ms in 900 .. 2500, "took " & $ms & " ms"
  check "two refusing addresses: an error, at once":
    var outcome = ""
    let ms = timed:
      outcome = outcomeOf exchange(@[refused, refused2], port, "localhost", tls)
    doAssert outcome.startsWith("QuicError: ") and "refused" in outcome, outcome
    doAssert ms < promptMs, "took " & $ms & " ms"
  check "no addresses: an error":
    let outcome = outcomeOf exchange(@[], port, "localhost", tls)
    doAssert outcome.startsWith("QuicError: "), outcome

  check "expired certificate, then a good one: served, nothing sent to the first":
    var r: Reply
    let seen = seenByOrigins(2): r = exchange(@[expired, valid], port, "localhost", tls)
    doAssert r == (200, "case=addr-valid"), "unexpected response: " & $r
    assertRefused(seen["addr-expired"], alertExpired)
    assertServed(seen["addr-valid"], "GET", auth)
  check "the verify callback sees each address's certificate and chooses":
    var asked = 0
    var picky = TlsConfig(insecureSkipVerify: true)
    picky.verifyCallback = proc(der: string): bool {.gcsafe.} =
      {.cast(gcsafe).}: inc asked
      {.cast(gcsafe).}: asked == 2
    var r: Reply
    let seen = seenByOrigins(2): r = exchange(@[expired, valid], port, "localhost", picky)
    doAssert r == (200, "case=addr-valid") and asked == 2, $r & ", asked " & $asked
    assertRefused(seen["addr-expired"], alertCertUnknown)
    assertServed(seen["addr-valid"], "GET", auth)
  check "wrong SPKI pin, then a silent address: the pin failure is reported":
    var outcome = ""
    let events = seenByOrigin("addr-valid"):
      outcome = outcomeOf exchange(@[valid, silent], port, "localhost",
                                   TlsConfig(caFile: ca, pinnedKeys: @["AAAA"]), 1500)
    doAssert "does not match any pin" in outcome, outcome
    assertRefused(events, alertCertUnknown)

  when defined(useChronos):
    check "cancelled while trying the second address: everything is released":
      proc run() {.async.} =
        let f = openConnAcrossChronos(@[silent, silent2], port, "localhost", tls,
                                      connectMs = budgetMs)
        await sleepAsync(400.milliseconds)
        doAssert openFds() > fds, "no attempt was in flight"
        await f.cancelAndWait()
        doAssert f.cancelled
      waitFor run()
      doAssert openFds() == fds, "descriptors: " & $fds & " before, " & $openFds() & " after"
  elif defined(useAsync):
    check "abandoned while trying the second address: it ends by itself":
      proc run() {.async.} =
        let f = openConnAcrossAsync(@[silent, silent2], port, "localhost", tls,
                                    connectMs = 800)
        doAssert not await f.withTimeout(400)
        doAssert openFds() > fds, "no attempt was in flight"
        for _ in 1 .. 40:
          if f.finished: break
          await sleepAsync(50)
        doAssert f.failed, "still trying"
      waitFor run()
  check "no attempt left a descriptor behind":
    when defined(useAsync) or defined(useChronos):
      proc settle() {.async.} =          # let the last connection's teardown finish
        when defined(useAsync): await sleepAsync(200)
        else: await sleepAsync(200.milliseconds)
      waitFor settle()
    doAssert openFds() == fds, "descriptors: " & $fds & " before, " & $openFds() & " after"

proc authorityOf(url: string): string =
  ## The origin's authority, not the alternative's (RFC 7838 2.1): from https://<it>/.
  url["https://".len .. ^2]

proc runFallback(ca, badUrl, goodUrl, v6Url, v4Url: string) =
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
    let events = seenByOrigin("valid"): r = upgradeAttempt(goodUrl)
    doAssert r == ("HTTP/2", "HTTP/3", 200), "unexpected exchange: " & $r
    assertServed(events, "POST", authorityOf(goodUrl))
  check "Alt-Svc to an expired h3 origin: the POST falls back to h2, nothing sent on h3":
    var r: tuple[first, second: string, status: int]
    let events = seenByOrigin("expired"): r = upgradeAttempt(badUrl)
    doAssert r == ("HTTP/2", "HTTP/2", 200), "unexpected exchange: " & $r
    assertRefused(events, alertExpired)
  # localhost is 127.0.0.1 and ::1, and only one of them answers. Whichever the resolver
  # puts first, one of the two rounds needs the second address.
  check "Alt-Svc to a host with a silent address: the POST goes over h3":
    for (url, name, dead) in [(v6Url, "only-v6", "127.0.0.1"), (v4Url, "only-v4", "::1")]:
      let hole = silentSocket(dead, findCase(name).port)
      defer: close(hole)
      var r: tuple[first, second: string, status: int]
      let events = seenByOrigin(name): r = upgradeAttempt(url)
      doAssert r == ("HTTP/2", "HTTP/3", 200), "silent on " & dead & ": " & $r
      assertServed(events, "POST", authorityOf(url))

let ca = getEnv("NAVI_H3V_CA")
case paramStr(1)
of "matrix": runMatrix(ca)
of "store": runStore(ca, paramStr(2), paramStr(3))
of "addresses": runAddresses(ca)
of "fallback": runFallback(ca, paramStr(2), paramStr(3), paramStr(4), paramStr(5))
else: quit "unknown mode: " & paramStr(1)

if failures.len > 0:
  echo "NAVI HTTP/3 VERIFY FAILED (", backend, "): ", failures.len, " checks"
  quit 1
echo "checks=", passed
