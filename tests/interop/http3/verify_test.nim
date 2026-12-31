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
##            <h2 to silent h3> <h2 to h3 that never answers a request>
##                              the client, dispatching over Alt-Svc
##   websocket                  the budget of the sync client's WebSocket open
##   close <h2 to good h3> <h2 to silent h3>
##                              closing the client, before and during a connect
## Prints `checks=<n>` at the end, which verify.sh adds up. -d:ssl -d:naviHttp3.
import std/[monotimes, nativesockets, net, os, posix, sets, strutils, tables]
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
  import std/importutils
  import navi/backend/quic
  import navi/core/altsvc
  const backend = "sync"
from navi/backend/lifetime import closeLifetime
from navi/backend/quic import h3CtxCacheStats, h3ReleaseTlsContexts
from navi/backend/tls_store import newTlsCtxStore, closeTlsCtxStore

{.compile: "../../support_dns.c".}       # counts who asks for silent.test
proc answerDns(on: cint) {.importc: "navi_test_dns_answer", cdecl.}
proc asked(): cint {.importc: "navi_test_dns_asked", cdecl.}

const
  secret = "Bearer navi-h3-verify-secret"   # must never reach an unverified origin
  budgetMs = 10_000
  promptMs = 5_000         # well inside budgetMs: something did not wait for it
  silentPort = 4476        # verify.sh's H3V_SILENT_PORT
  alertExpired = 45
  alertCertUnknown = 46    # what a refused pin or verify callback reports

# Faults on the UDP socket, see there.
{.compile: "socket_faults.c".}
var
  faultErrno {.importc: "navi_fault_errno".}: cint
  faultSends {.importc: "navi_fault_sends".}: cint
  faultAfterRecv {.importc: "navi_fault_after_recv".}: cint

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

proc nothing() = discard

proc exchange(ips: seq[string], port: int, host: string, tls: TlsConfig,
              connectMs = budgetMs, connected: proc() = nothing): Reply =
  ## Open a connection as https://<host> to whichever of `ips` works, and send one
  ## request carrying `secret`. `connected` runs in between.
  when defined(useAsync) or defined(useChronos):
    proc run(): Future[Reply] {.async.} =
      when defined(useAsync):
        let c = await openConnAcrossAsync(ips, port, host, tls, connectMs = connectMs)
      else:
        let c = await openConnAcrossChronos(ips, port, host, tls, connectMs = connectMs)
      {.cast(gcsafe).}:
        {.cast(raises: []).}: connected()
      let r = await c.requestOnConn("GET", "/", @[("authorization", secret)], "")
      await c.closeConn()
      return (r.status, r.body)
    waitFor run()
  else:
    let c = h3OpenAcross(ips, port, host, tls, connectMs = connectMs)
    try:
      connected()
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
  var closed, quiet, lines = 0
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
    # Everything there was is closed, and no more is coming: fail without the full wait.
    let now = logLines().len
    quiet = if closed == result.len and now == lines: quiet + 1 else: 0
    lines = now
    if quiet > 40: break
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
  except CatchableError, Defect:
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

  check "a config that OpenSSL would only read in part: refused, nothing sent":
    const damaged = "-----BEGIN CERTIFICATE-----\nMIIBgarbage\n-----END CERTIFICATE-----\n"
    let headless = getTempDir() / "navi_headless.pem"    # its second one has no first line
    writeFile(headless, readFile(getEnv("NAVI_H3V_CLIENT") & ".pem") &
                        damaged[damaged.find('\n') + 1 .. ^1])
    discard seenByOrigins(0):
      for (tls, why) in {TlsConfig(caFile: ca & "\0x"): "NUL in TlsConfig.caFile",
          TlsConfig(caFile: ca, password: "secret\0x"): "NUL in TlsConfig.password",
          TlsConfig(caBundle: readFile(ca) & damaged): "damaged certificate in TlsConfig.caBundle",
          TlsConfig(caFile: ca, certPem: readFile(getEnv("NAVI_H3V_CLIENT") & ".pem") & damaged,
                    keyPem: readFile(getEnv("NAVI_H3V_CLIENT") & ".key")):
            "damaged certificate in TlsConfig.certPem",
          TlsConfig(caFile: ca, certFile: headless, keyFile: getEnv("NAVI_H3V_CLIENT") & ".key"):
            "damaged PEM block in " & headless,
          TlsConfig(caBundle: readFile(ca) & "-----BEGIN CERTIFICATE-----\nMIIB"):
            "damaged PEM block in TlsConfig.caBundle"}:
        let outcome = outcomeOf exchange(valid, tls)
        doAssert why in outcome, outcome
  # The origin asks for a client certificate, and logs any it is sent.
  let creds = getEnv("NAVI_H3V_CLIENT")
  proc askMtls(name: string, verify = true, pins: seq[string] = @[]): Reply =
    let tls = TlsConfig(caFile: ca, certFile: creds & ".pem", keyFile: creds & ".key",
                        insecureSkipVerify: not verify, pinnedKeys: pins)
    exchange(@["127.0.0.1"], findCase(name).port, "localhost", tls)
  for (name, verify) in {"mtls": true, "mtls-expired": false}:
    check name & ": sent the client certificate once accepted, verify=" & $verify:
      var r: Reply
      let events = seenByOrigin(name): r = askMtls(name, verify)
      doAssert r == (200, "case=" & name), "unexpected response: " & $r
      doAssert "client-certificate CN=navi h3 client" in events, $events
  check "mtls-expired: refused, the client certificate is not sent":
    var outcome = ""
    let events = seenByOrigin("mtls-expired"):
      outcome = outcomeOf askMtls("mtls-expired")
    doAssert outcome == "x509 10", outcome
    assertRefused(events, alertExpired)
  check "mtls: wrong SPKI pin, the client certificate is not sent":
    var outcome = ""
    let events = seenByOrigin("mtls"):
      outcome = outcomeOf askMtls("mtls", pins = @["AAAA"])
    doAssert "does not match any pin" in outcome, outcome
    assertRefused(events, alertCertUnknown)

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
  result.setBlocking(false)            # for `sendersTo`

proc sendersTo(hole: SocketHandle): int =
  ## How many sockets have sent something to `hole`.
  var seen: HashSet[(uint32, uint16)]
  var buf: array[2048, byte]
  while true:
    var a: Sockaddr_in
    var alen = SockLen(sizeof a)
    if recvfrom(hole, addr buf, buf.len.cint, 0, cast[ptr SockAddr](addr a),
                addr alen) < 0: break
    seen.incl (uint32(a.sin_addr.s_addr), uint16(a.sin_port))
  seen.len

proc openFds(): int =
  for _ in walkDir("/proc/self/fd"): inc result

proc fdSet(): HashSet[string] =
  for (_, path) in walkDir("/proc/self/fd"):
    let target = expandSymlink(path)
    if not target.endsWith("/fd"): result.incl path.extractFilename & " " & target

template timed(body: untyped): int =
  block:
    let t0 = getMonoTime()
    body
    int((getMonoTime() - t0).inMilliseconds)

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

  proc checkServed(ips: seq[string], by: string, tls = tls, connectMs = budgetMs,
                   connected: proc() = nothing) =
    ## Only the origin `by` hears from the client, and is served without a long wait.
    var r: Reply
    var ms = 0
    let events = seenByOrigin(by):
      ms = timed: r = exchange(ips, port, "localhost", tls, connectMs, connected)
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
      var ms = 0
      let events = seenByOrigin("addr-expired"):
        ms = timed: outcome = outcomeOf exchange(@[expired, dead], port, "localhost", tls)
      doAssert outcome == "x509 10", outcome
      doAssert ms < promptMs, "took " & $ms & " ms"
      assertRefused(events, alertExpired)
    check "a " & what & " address, then an expired certificate: the rejection is reported":
      var outcome = ""
      var ms = 0
      let events = seenByOrigin("addr-expired"):
        ms = timed: outcome = outcomeOf exchange(@[dead, expired], port, "localhost", tls)
      doAssert outcome == "x509 10", outcome
      doAssert ms < promptMs, "took " & $ms & " ms"
      assertRefused(events, alertExpired)
  check "silent IPv4 address, then a good IPv6 one: served by the good one":
    checkServed(@[silent, valid6], "addr-valid6")
  check "two silent addresses and a refusing one, then a good one: served":
    checkServed(@[silent, silent2, refused, valid], "addr-valid")
  check "a slow address keeps the whole budget: served by it":
    # Two round trips of 400 ms: more than an equal share of the budget.
    checkServed(@[slow, silent], "addr-slow", connectMs = 1500)
  check "expired certificate, then a slow good one: served by the slow one":
    var r: Reply
    let seen = seenByOrigins(2): r = exchange(@[expired, slow], port, "localhost", tls)
    doAssert r == (200, "case=addr-slow"), "unexpected response: " & $r
    assertRefused(seen["addr-expired"], alertExpired)
    assertServed(seen["addr-slow"], "GET", auth)
  when backend == "sync":                # `initH3Dial` decides for all three
    check "a host with 24 silent addresses: 16 are tried":
      # Nobody listens on this port, so one socket can hear all of 127.0.0.0/8.
      let sink = silentSocket("0.0.0.0", port + 10)
      defer: close(sink)
      var many: seq[string]
      for i in 1 .. 24: many.add "127.1.0." & $i
      let outcome = outcomeOf exchange(many, port + 10, "localhost", tls, 24 * 250 + 500)
      doAssert outcome.startsWith("QuicError: "), outcome
      let tried = sendersTo(sink)
      doAssert tried == 16, "tried " & $tried
  for ms in [high(int), high(int) div 1_000_000, 0, -1, low(int)]:
    check "connect timeout " & $ms & ": served":
      checkServed(@[valid], "addr-valid", connectMs = ms)
  check "an open connection holds one descriptor, closed on exec":
    var added: HashSet[string]
    var inherited: seq[string]
    let before = fdSet()
    checkServed(@[valid], "addr-valid", connected = proc() =
      added = fdSet() - before
      for f in added:
        let fd = cint(parseInt(f.split(' ')[0]))
        if (fcntl(fd, F_GETFD) and FD_CLOEXEC) == 0: inherited.add f)
    doAssert added.len == 1, "added " & $added
    doAssert inherited.len == 0, "a child process would get " & $inherited

  # What the socket reports only matters while nothing has answered.
  for (err, name) in {posix.EPERM: "EPERM", posix.EMSGSIZE: "EMSGSIZE"}:
    check "sending fails with " & name & ": an error, at once":
      faultErrno = err
      faultSends = high(cint)
      defer: faultSends = 0
      var outcome = ""
      let ms = timed: outcome = outcomeOf exchange(@[valid], port, "localhost", tls)
      doAssert outcome.startsWith("QuicError: ") and $strerror(err) in outcome, outcome
      doAssert ms < promptMs, "took " & $ms & " ms"
  check "\"unreachable\" once the server has answered: served":
    faultErrno = posix.ECONNREFUSED
    faultAfterRecv = 1
    checkServed(@[valid], "addr-valid")
    doAssert faultAfterRecv == 0, "the fault was not reached"
  for (err, name) in {posix.ECONNREFUSED: "ECONNREFUSED", posix.EPERM: "EPERM",
                      posix.EMSGSIZE: "EMSGSIZE"}:
    check "sending fails with " & name & " on an open connection: served":
      checkServed(@[valid], "addr-valid", connected = proc() =
        faultErrno = err
        faultSends = 1)
      doAssert faultSends == 0, "the fault was not reached"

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
    var ms = 0
    let events = seenByOrigin("addr-valid"):
      ms = timed:
        outcome = outcomeOf exchange(@[valid, silent], port, "localhost",
                                     TlsConfig(caFile: ca, pinnedKeys: @["AAAA"]))
    doAssert "does not match any pin" in outcome, outcome
    doAssert ms < promptMs, "took " & $ms & " ms"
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
    # Race once more: an attempt left open by a check above may have timed out by now.
    var r: Reply
    let ms = timed: r = exchange(@[silent, valid], port, "localhost", tls)
    doAssert r == (200, "case=addr-valid") and ms < promptMs, $r & " in " & $ms & " ms"
    when defined(useAsync) or defined(useChronos):
      proc settle() {.async.} =          # let the last connection's teardown finish
        when defined(useAsync): await sleepAsync(200)
        else: await sleepAsync(200.milliseconds)
      waitFor settle()
    doAssert openFds() == fds, "descriptors: " & $fds & " before, " & $openFds() & " after"

proc authorityOf(url: string): string =
  ## The origin's authority, not the alternative's (RFC 7838 2.1): from https://<it>/.
  url["https://".len .. ^2]

proc runFallback(ca, badUrl, goodUrl, v6Url, v4Url, silentUrl, muteUrl: string) =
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
      var ms = 0
      let events = seenByOrigin(name): ms = timed: r = upgradeAttempt(url)
      doAssert r == ("HTTP/2", "HTTP/3", 200), "silent on " & dead & ": " & $r
      # Before the first attempt times out, after half of `budgetMs`.
      doAssert ms < budgetMs div 2 - 500, "silent on " & dead & ": took " & $ms & " ms"
      assertServed(events, "POST", authorityOf(url))

  proc clientFor(change: proc(cfg: var NaviConfig)): Navi =
    var cfg = initNaviConfig()
    cfg.tls.caFile = ca
    cfg.http = {H1, H2, H3}
    cfg.retry.limit = 0
    change(cfg)
    newNavi(cfg)
  template now(x: untyped): untyped =
    when defined(useAsync) or defined(useChronos): waitFor x else: x

  check "Alt-Svc to an h3 origin with the wrong SPKI pin: refused once, then left alone":
    # The pin is the h2 origin's. Trust is by pin alone, so that this and not the
    # expiry date is what refuses the h3 one.
    let api = clientFor(proc(cfg: var NaviConfig) =
      cfg.tls.insecureSkipVerify = true
      cfg.tls.pinnedKeys = @[getEnv("NAVI_H3V_PIN")])
    var versions: seq[string]
    var outcome = ""
    let events = seenByOrigin("expired"):
      versions.add now(api.get(badUrl)).httpVersion
      try: versions.add now(api.get(badUrl)).httpVersion      # must not fall back
      except ValueError as e: outcome = e.msg
      for _ in 1 .. 2: versions.add now(api.get(badUrl)).httpVersion
    now api.close()
    doAssert "does not match any pin" in outcome, outcome & " " & $versions
    doAssert versions == @["HTTP/2", "HTTP/2", "HTTP/2"], $versions
    assertRefused(events, alertCertUnknown)

  let hole = silentSocket("127.0.0.1", silentPort)
  defer: close(hole)
  for limit in ["total", "attempt"]:
    check "Alt-Svc to a silent h3 origin, only timeouts." & limit & " set: over h2 in time":
      const limitMs = 3000
      let api = clientFor(proc(cfg: var NaviConfig) =
        if limit == "total": cfg.timeouts.total = limitMs
        else: cfg.timeouts.attempt = limitMs)
      doAssert now(api.get(silentUrl)).httpVersion == "HTTP/2"
      discard sendersTo(hole)
      var version = ""
      let ms = timed: version = now(api.post(silentUrl, body = "x")).httpVersion
      doAssert sendersTo(hole) == 1, "h3 was not tried"
      # The handshake gets half. One that got all of it would leave a few milliseconds,
      # which are enough for this origin.
      doAssert version == "HTTP/2" and ms < limitMs * 3 div 4, version & " in " & $ms & " ms"
      doAssert now(api.get(silentUrl)).httpVersion == "HTTP/2"
      doAssert sendersTo(hole) == 0, "h3 was tried again"
      now api.close()

  # muteUrl's h3 origin takes 400 ms for the handshake, says nothing and hangs up after
  # 8 s, so that a limit that does not work fails its check instead of hanging it.
  when not defined(useAsync) and not defined(useChronos):
    # An origin that answers neither QUIC nor TLS: its TCP port only takes connections.
    let staller = newSocket()
    staller.setSockOpt(OptReuseAddr, true)
    staller.bindAddr(Port(silentPort), "127.0.0.1")
    staller.listen()
    defer: staller.close()
    let stallUrl = "https://localhost:" & $silentPort & "/"
    for how in ["request", "stream"]:
      check "silent h3 origin, then no answer over TCP: the " & how & " has one budget":
        const limitMs = 2500
        let api = clientFor(proc(cfg: var NaviConfig) = cfg.timeouts.total = limitMs)
        privateAccess(typeof(api[]))
        api.altSvc.record("https", "localhost", silentPort,
                          "h3=\"127.0.0.1:" & $silentPort & "\"; ma=60")
        var outcome = ""
        let ms = timed:
          try:
            outcome = if how == "stream": api.stream.get(stallUrl).httpVersion
                      else: api.get(stallUrl).httpVersion
          except navi.TimeoutError: outcome = "timeout"
        doAssert outcome == "timeout" and ms in 2400 .. 3200, outcome & " in " & $ms & " ms"
        api.close()
    check "h3 origin without room for a stream, then no answer over TCP: one budget":
      # Nothing was sent on h3, so even a POST falls back. The handshake took 400 ms.
      const limitMs = 1500
      let api = clientFor(proc(cfg: var NaviConfig) = cfg.timeouts.total = limitMs)
      privateAccess(typeof(api[]))
      api.altSvc.record("https", "localhost", silentPort,
                        "h3=\"127.0.0.1:" & $findCase("full").port & "\"; ma=60")
      var outcome = ""
      var ms = 0
      let events = seenByOrigin("full"):
        ms = timed:
          try: outcome = api.stream(POST, stallUrl, body = "x").httpVersion
          except navi.TimeoutError: outcome = "timeout"
      doAssert events.len > 0, "h3 was not tried"
      doAssert outcome == "timeout" and ms in 1400 .. 1800, outcome & " in " & $ms & " ms"
      api.close()
    for limit in ["read", "total"]:
      check "h3 origin that never answers, timeouts." & limit & ": stream() gives up in time":
        const limitMs = 2500
        let api = clientFor(proc(cfg: var NaviConfig) =
          if limit == "total": cfg.timeouts.total = limitMs
          else: cfg.timeouts.read = limitMs)
        doAssert api.get(muteUrl).httpVersion == "HTTP/2"
        var outcome = ""
        let ms = timed:
          try: outcome = api.stream.get(muteUrl).httpVersion
          except navi.TimeoutError: outcome = "timeout"
        doAssert outcome == "timeout" and ms in 2400 .. 3500, outcome & " in " & $ms & " ms"
        api.close()
    check "h3 origin that never answers, timeouts.attempt: one attempt is one budget":
      # The handshake is paid out of the attempt, not on top of it.
      const limitMs = 2500
      let api = clientFor(proc(cfg: var NaviConfig) = cfg.timeouts.attempt = limitMs)
      doAssert api.get(muteUrl).httpVersion == "HTTP/2"
      var outcome = ""
      let ms = timed:
        try: outcome = api.get(muteUrl).httpVersion
        except navi.TimeoutError: outcome = "timeout"
      doAssert outcome == "timeout" and ms in 2400 .. 2800, outcome & " in " & $ms & " ms"
      api.close()

proc runWebSocket(ca: string) =
  when not defined(useAsync) and not defined(useChronos):
    proc open(name: string, connectMs: int): tuple[ms: int, outcome: string] =
      let port = findCase(name).port
      result.ms = timed:
        try:
          let (pump, status, _) = openWsH3("127.0.0.1", port, "localhost",
                                           TlsConfig(caFile: ca), "/", @[],
                                           connectMs = connectMs)
          wsClose(pump)
          result.outcome = "opened with " & $status
        except CatchableError as e: result.outcome = $e.name & ": " & e.msg
    check "WebSocket to a slow server without SETTINGS: one connect budget for it all":
      # The handshake takes 400 ms of it.
      let (ms, outcome) = open("mute", 2000)
      doAssert "timed out" in outcome, outcome
      doAssert ms in 1900 .. 2300, "took " & $ms & " ms"
    for (name, why) in {"ws-reset": "UnprocessedError",        # H3_REQUEST_REJECTED
                        "ws-hangup": "closed before the CONNECT response"}:
      check name & ": the WebSocket open fails, at once":
        let (ms, outcome) = open(name, budgetMs)
        doAssert why in outcome, outcome
        doAssert ms < promptMs, "took " & $ms & " ms"

proc runClose(ca, goodUrl, silentUrl: string) =
  ## A closed client opens no QUIC connection, and gives up the ones it was opening.
  const
    closedError = "ClientClosedError: "
    soonMs = 1500                    # nothing here sets a timeout, so h3's 30 s would apply
  proc clientFor(http: set[HttpVersion]): Navi =
    var cfg = initNaviConfig()
    cfg.tls.caFile = ca
    cfg.http = http
    cfg.retry.limit = 8              # whose delays add up to far more than `soonMs`
    newNavi(cfg)
  proc storeOf(tls: TlsConfig): TlsConfig =
    ## `tls` as it is inside a client.
    result = tls
    result.contextStore = newTlsCtxStore(tls)
  proc shut(tls: TlsConfig) =
    closeLifetime(tls.contextStore)
    closeTlsCtxStore(tls.contextStore)
    h3ReleaseTlsContexts(tls.contextStore)
  template now(x: untyped): untyped =
    when defined(useAsync) or defined(useChronos): waitFor x else: x
  template failure(body: untyped): string =
    block:
      var outcome = "it succeeded"
      try:
        when typeof(body) is void: body
        else: discard body
      except CatchableError as e: outcome = $e.name & ": " & e.msg
      outcome
  template assertNoConnection(body: untyped) =
    let seen = logLines().len - 1        # an earlier connection may still log its end
    body
    os.sleep(300)
    for line in logLines()[seen .. ^2]:
      doAssert not line.endsWith(" open"), "an origin saw " & line
  proc cached(): int = h3CtxCacheStats().entries

  check "closed client: requests open no h3 connection and cache no context":
    let before = cached()
    let api = clientFor({H1, H2, H3})
    doAssert now(api.get(goodUrl)).httpVersion == "HTTP/2"        # which names the h3 origin
    now api.close()
    assertNoConnection:
      let buffered = failure(now api.post(goodUrl, body = "x"))
      doAssert buffered.startsWith(closedError), buffered
      let streamed = failure(now api.stream.get(goodUrl))
      doAssert streamed.startsWith(closedError), streamed
    doAssert cached() == before
  check "closed client: a WebSocket opens no h3 connection and caches no context":
    let before = cached()
    let api = clientFor({H3})
    now api.close()
    assertNoConnection:
      answerDns(1)
      let lookups = asked()
      for host in ["localhost:" & $findCase("mute").port, "silent.test:1"]:
        let outcome = failure(now api.websocket("wss://" & host & "/"))
        doAssert outcome.startsWith(closedError), outcome
      doAssert asked() == lookups, "the host was looked up"
    doAssert cached() == before
  check "the verify callback closes the client: its connection is not used":
    let before = cached()
    var tls = storeOf TlsConfig(caFile: ca)
    let store = tls.contextStore
    tls.verifyCallback = proc(der: string): bool {.gcsafe.} =
      closeLifetime(store)
      true
    var outcome = ""
    let events = seenByOrigin("valid"):
      outcome = failure(exchange(findCase("valid"), tls))
    doAssert outcome.startsWith(closedError), outcome
    doAssert events.len == 2 and events[1].startsWith("closed "), $events
    shut(tls)
    doAssert cached() == before

  when defined(useAsync) or defined(useChronos):
    proc pause(ms: int) =
      when defined(useAsync): waitFor sleepAsync(ms)
      else: waitFor sleepAsync(ms.milliseconds)
    template soon(fut: untyped): bool =
      let started = getMonoTime()
      while not fut.finished and (getMonoTime() - started).inMilliseconds < soonMs: pause(10)
      fut.finished
    template waitUntil(cond: untyped) =
      var met = false
      for _ in 1 .. 200:
        met = cond                     # once: `sendersTo` uses up what it reports
        if met: break
        pause(10)
      doAssert met, astToStr(cond)
    proc soonAfter(steps: int, act: proc() {.gcsafe, raises: [].}) {.gcsafe, raises: [].} =
      ## Run `act` after `steps` rounds through the event loop's callback queue.
      proc round() {.gcsafe, raises: [].} =
        if steps == 0: act() else: soonAfter(steps - 1, act)
      {.cast(raises: []).}:
        when defined(useAsync): callSoon(proc() {.gcsafe.} = round())
        else: callSoon(proc(udata: pointer) {.gcsafe, raises: [].} = round())
    proc open(ips: seq[string], port: int, tls: TlsConfig): auto =
      when defined(useAsync): openConnAcrossAsync(ips, port, "localhost", tls)
      else: openConnAcrossChronos(ips, port, "localhost", tls)

    let hole = silentSocket("127.0.0.1", silentPort)
    defer: close(hole)
    for what in ["request", "stream", "WebSocket"]:
      check "closing the client ends the h3 connect of a " & what & ", at once":
        let before = cached()
        let fds = openFds()              # before the client's h2 connection
        let api = clientFor(if what == "WebSocket": {H3} else: {H1, H2, H3})
        if what != "WebSocket":
          doAssert now(api.get(silentUrl)).httpVersion == "HTTP/2"
        discard sendersTo(hole)
        template closeDuring(connect: untyped) =
          let fut = connect
          waitUntil sendersTo(hole) == 1
          let closing = api.close()
          doAssert soon(closing), "close waits for the connect"
          now closing
          doAssert soon(fut), "the connect goes on"
          let outcome = failure(now fut)
          doAssert outcome.startsWith(closedError), outcome
        case what
        of "request": closeDuring api.get(silentUrl)
        of "stream": closeDuring api.stream.get(silentUrl)
        # (One address: a second one would wake the race as well, now or later.)
        else: closeDuring api.websocket("wss://127.0.0.1:" & $silentPort & "/")
        waitUntil openFds() <= fds
        doAssert cached() == before
    check "closing the client while its h3 connect waits: no other address is tried":
      let second = silentSocket("127.0.0.2", silentPort)
      defer: close(second)
      discard sendersTo(hole)
      let tls = storeOf TlsConfig(caFile: ca)
      let fut = open(@["127.0.0.1", "127.0.0.2"], silentPort, tls)
      waitUntil sendersTo(hole) == 1
      shut(tls)
      doAssert soon(fut), "still trying"
      let outcome = failure(now fut)
      doAssert outcome.startsWith(closedError), outcome
      pause(400)                       # the second was due after 250 ms
      doAssert sendersTo(second) == 0, "the second address was tried"
    check "a WebSocket given up while it waits for SETTINGS: its connection is closed":
      # The server would hang up by itself, but only 8 s later.
      var cfg = initNaviConfig()
      cfg.tls.caFile = ca
      cfg.http = {H3}
      cfg.timeouts.total = 1500
      let api = newNavi(cfg)
      let fds = openFds()
      let events = seenByOrigin("mute"):
        let outcome = failure(now api.websocket(
          "wss://localhost:" & $findCase("mute").port & "/"))
        doAssert outcome.startsWith("TimeoutError: "), outcome
        waitUntil openFds() <= fds
      doAssert "handshake" in events, $events
      now api.close()
    check "closing the client as its h3 connect succeeds: the connection is not handed out":
      let before = cached()
      # At every point from the verify callback until the opener is done.
      let port = findCase("addr-valid").port
      let quiet = silentSocket("127.0.0.5", port)
      defer: close(quiet)
      var closedInTime = 0
      for steps in 0 .. 12:
        let fds = openFds()
        var tls = storeOf TlsConfig(caFile: ca)
        let store = tls.contextStore
        var isDone: proc(): bool {.gcsafe, raises: [].}
        var inTime = false
        tls.verifyCallback = proc(der: string): bool {.gcsafe.} =
          {.cast(gcsafe).}:
            soonAfter(steps, proc() {.gcsafe, raises: [].} =
              {.cast(gcsafe).}:
                inTime = not isDone()
                closeLifetime(store))
          true
        let fut = open(@["127.0.0.5", "127.0.0.3"], port, tls)
        isDone = proc(): bool {.gcsafe, raises: [].} = fut.finished
        waitUntil fut.finished
        pause(20)
        let outcome = failure(now((now fut).closeConn()))
        if inTime:
          inc closedInTime
          doAssert outcome.startsWith(closedError), $steps & " steps: " & outcome
        waitUntil openFds() <= fds
        shut(tls)
      doAssert closedInTime in 2 .. 12, $closedInTime
      doAssert cached() == before

let ca = getEnv("NAVI_H3V_CA")
case paramStr(1)
of "matrix": runMatrix(ca)
of "store": runStore(ca, paramStr(2), paramStr(3))
of "addresses": runAddresses(ca)
of "fallback": runFallback(ca, paramStr(2), paramStr(3), paramStr(4), paramStr(5),
                          paramStr(6), paramStr(7))
of "websocket": runWebSocket(ca)
of "close": runClose(ca, paramStr(2), paramStr(3))
else: quit "unknown mode: " & paramStr(1)

if failures.len > 0:
  echo "NAVI HTTP/3 VERIFY FAILED (", backend, "): ", failures.len, " checks"
  quit 1
echo "checks=", passed
