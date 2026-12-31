## The client half of tests/interop/tls_conformance.sh: every certificate defect
## the suite knows, against navi's three native OpenSSL backends.
## Built three ways, like host_verify.nim:
##   nim c ...                -> navi (sync)
##   nim c -d:useAsync ...    -> navi/asyncdispatch
##   nim c -d:useChronos ...  -> navi/chronos
##
##   tls_conformance <mode> <server ready file> <pki dir>
##
## Modes: `cases` (trust comes from caFile), `store-reject` (no caFile, and the
## default store does not hold the test CA), `store-env-file` and `store-env-dir`
## (the same, while SSL_CERT_FILE or SSL_CERT_DIR offers it) and `store-accept` (the
## default store does hold it).
##
## A rejection only counts when all of this holds, so that neither a dead server
## nor a disabled check can pass for one:
##   * the same server answers 200 with verification off, and its record shows the
##     Authorization header arriving, so the detector is known to detect;
##   * with verification on the error names the exact X509 code;
##   * the server saw one connection, the matching TLS alert, and no application
##     data, so navi refused during the handshake and leaked nothing.
##
## The `resumed` cases are the exception: they need the check that FOLLOWS the
## handshake. A resumed handshake carries no certificate, so OpenSSL verifies nothing
## in it, and a session cached with verification off gets a bad server that far. Only
## `verifyPeer` is then left to refuse it, on every way of opening a connection.
import std/[net, openssl, os, strutils, tables]
when defined(useAsync):
  import navi/asyncdispatch
  const backend {.strdefine: "naviTlsLabel".} = "asyncdispatch"
elif defined(useChronos):
  import navi/chronos
  const backend {.strdefine: "naviTlsLabel".} = "chronos"
else:
  import std/macros
  import navi
  const backend {.strdefine: "naviTlsLabel".} = "sync"
  template await(x: untyped): untyped = x
  macro async(p: untyped): untyped =
    ## Lets the sync build share the async signatures: Future[T] becomes T.
    result = p
    result.params[0] = if p.params[0][1].eqIdent("void"): newEmptyNode()
                       else: p.params[0][1]

const
  secret = "navi-tls-conformance-secret"   # as in tls_conformance_server.py
  bareIp = "127.0.0.1"
  bareIp6 = "::1"
  dnsName = "localhost"

type
  Bad = object
    name: string    ## server case
    host: string    ## the host the URL names
    code: int       ## X509_V_ERR_*
    alert: string   ## the TLS alert OpenSSL maps that code to

  Outcome = object
    status: int     ## 0 when the request raised
    err: string

  Record = Table[string, string]

  Suite = ref object
    server: Table[string, string]
    pki: string
    passed: int
    failed: int

const badCases = [
  Bad(name: "expired", host: bareIp, code: 10, alert: "certificate_expired"),
  Bad(name: "not-yet-valid", host: bareIp, code: 9, alert: "bad_certificate"),
  Bad(name: "wrong-name", host: dnsName, code: 62, alert: "bad_certificate"),
  Bad(name: "wrong-ip", host: bareIp, code: 64, alert: "bad_certificate"),
  Bad(name: "wrong-ip6", host: bareIp6, code: 64, alert: "bad_certificate"),
  Bad(name: "self-signed", host: bareIp, code: 18, alert: "unknown_ca"),
  Bad(name: "untrusted-root", host: bareIp, code: 19, alert: "unknown_ca"),
  Bad(name: "untrusted-root-omitted", host: bareIp, code: 20, alert: "unknown_ca"),
  Bad(name: "missing-intermediate", host: bareIp, code: 20, alert: "unknown_ca"),
  Bad(name: "expired-intermediate", host: bareIp, code: 10,
      alert: "certificate_expired"),
  Bad(name: "non-ca-issuer", host: bareIp, code: 79, alert: "unknown_ca"),
  Bad(name: "client-eku", host: bareIp, code: 26, alert: "unsupported_certificate"),
  Bad(name: "bad-signature", host: bareIp, code: 7, alert: "decrypt_error"),
  Bad(name: "weak-digest", host: bareIp, code: 68, alert: "bad_certificate"),
  Bad(name: "sha1-digest", host: bareIp, code: 68, alert: "bad_certificate"),
  Bad(name: "sha1-intermediate", host: bareIp, code: 68, alert: "bad_certificate"),
]

proc known(b: Bad): Bad =
  ## `b` as LibreSSL reports it. It refuses the same certificates, with an alert and
  ## sometimes a code of its own.
  result = b
  when backend == "libressl":
    case b.code
    of 18: result.code = 20      # a certificate that is no CA is not looked for
    of 79: result.code = 24      # "invalid CA certificate"
    of 62, 64, 66, 67, 68: result.alert = "certificate_unknown"
    else: discard

const pathCases = ["wrong-name", "expired"]
  ## What every further way of opening a connection must refuse: one certificate that
  ## fails the identity check and one that fails the chain check.

proc bad(name: string): Bad =
  for b in badCases:
    if b.name == name: return known(b)
  raise newException(ValueError, "no such case: " & name)

# --- the recording server -----------------------------------------------------

proc parseRecord(line: string): Record =
  for field in line.split('\t'):
    let eq = field.find('=')
    result[field[0 ..< eq]] = field[eq + 1 .. ^1]

proc ask(s: Suite, command: string): seq[Record] =
  ## One round trip on the server's control port. Always a blocking std/net
  ## socket: this is the referee, so it must not run on the code under test.
  {.cast(raises: [CatchableError]).}:   # std/net infers Exception; chronos forbids it
    let sock = net.dial(bareIp, net.Port(parseInt(s.server["control"])))
    defer: net.close(sock)
    net.send(sock, command & "\n")
    while true:
      let line = net.recvLine(sock, timeout = 30_000)
      if line.len == 0: break
      result.add parseRecord(line)

proc take(s: Suite, name: string): seq[Record] = s.ask("take " & name)

proc url(s: Suite, name, host: string, scheme = "https"): string =
  let authority = if ':' in host: "[" & host & "]" else: host
  scheme & "://" & authority & ":" & s.server["port." & name] & "/"

# --- verdicts -----------------------------------------------------------------

proc verdict(s: Suite, name, problem: string) =
  ## Count one check: `problem` is empty when it passed. tls_sabotage.sh reads the
  ## `FAIL [backend] <case>:` lines, so keep their shape.
  if problem.len == 0:
    inc s.passed
  else:
    inc s.failed
    echo "FAIL [", backend, "] ", name, ": ", problem

proc servedProblem(o: Outcome, records: seq[Record], wantStatus = 200): string =
  ## The request reached the server, credentials included, over one connection.
  if o.err.len > 0: return "raised: " & o.err
  if o.status != wantStatus: return "status " & $o.status
  if records.len != 1: return "expected one server record, got " & $records
  let r = records[0]
  if r.getOrDefault("hs") != "ok": return "handshake record " & $r
  if r.getOrDefault("secret") != "true": return "the server did not see the secret: " & $r

proc errorProblem(o: Outcome, b: Bad): string =
  ## The client side of a rejection: the X509 code, in navi's documented form.
  if o.err.len == 0: return "ACCEPTED with status " & $o.status
  let prefix = "navi: TLS handshake failed for " & b.host &
               ": certificate verification failed: "
  if not o.err.startsWith(prefix) or not o.err.endsWith(" (" & $b.code & ")"):
    return "expected '" & prefix & "... (" & $b.code & ")', got '" & o.err & "'"

proc recordProblem(records: seq[Record], b: Bad): string =
  ## The server side of a rejection: one attempt, the right alert, no data.
  if records.len != 1: return "expected one server record, got " & $records
  let r = records[0]
  if r.getOrDefault("app") != "0": return "APPLICATION DATA SENT: " & $r
  if r.getOrDefault("hs") != "alert" or r.getOrDefault("alert") != b.alert:
    return "expected alert " & b.alert & ", got " & $r

# --- requests -----------------------------------------------------------------

proc config(s: Suite, verify = true, ca = "ca.crt", bounded = true): NaviConfig =
  ## `ca` names a file in the PKI directory; "" leaves the default trust store.
  ## `bounded = false` sets no timeouts, which on sync selects another handshake loop.
  result = initNaviConfig()
  if ca.len > 0: result.tls.caFile = s.pki / ca
  result.tls.verify = verify
  result.retry.limit = 0
  result.throwHttpErrors = false
  if bounded:
    result.timeouts.connect = 15_000
    result.timeouts.total = 20_000
  else:
    result.timeouts = default(typeof(result.timeouts))
  result.headers["Authorization"] = "Bearer " & secret

proc errorText(e: ref CatchableError): string =
  ## The message without the "Async traceback:" asyncdispatch appends in debug builds.
  let cut = e.msg.find("\nAsync traceback:")
  result = if cut < 0: e.msg else: e.msg[0 ..< cut]
  if result.len == 0: result = "unnamed " & $e.name

proc attempt(client: Navi, url: string): Future[Outcome] {.async.} =
  try:
    let response = await client.get(url)
    result.status = response.status
  except CatchableError as e:
    result.err = errorText(e)

proc attempt(cfg: NaviConfig, url: string): Future[Outcome] {.async.} =
  ## One request on a client of its own, so nothing is pooled or resumed.
  let client = newNavi(cfg)
  result = await client.attempt(url)
  await client.close()

proc attemptWs(client: Navi, url: string): Future[Outcome] {.async.} =
  try:
    let ws = await client.websocket(url,
      headers = initHeaders({"Authorization": "Bearer " & secret}))
    result.status = 101
    await ws.close()
  except CatchableError as e:
    result.err = errorText(e)

proc attemptWs(cfg: NaviConfig, url: string): Future[Outcome] {.async.} =
  let client = newNavi(cfg)
  result = await client.attemptWs(url)
  await client.close()

# --- checks -------------------------------------------------------------------

proc checkServed(s: Suite, label, record: string, cfg: NaviConfig,
                 url: string): Future[void] {.async.} =
  let outcome = await attempt(cfg, url)
  s.verdict(label, servedProblem(outcome, s.take(record)))

const maxTries = when defined(windows): 3 else: 1
  ## A client that rejects us closes with unread data, so the connection resets,
  ## and Windows discards an alert that arrived but was not yet read. That loss is
  ## the platform's, so there (only) a rejection whose record says "reset" is tried
  ## again. What the client raised must be right in every round: only the server's
  ## record gets another chance, and never after an accepted certificate, a wrong
  ## alert or a clean close.

proc checkRejected(s: Suite, label, record: string, b: Bad, cfg: NaviConfig,
                   url: string, ws = false): Future[void] {.async.} =
  ## Two checks: what the client raised, and what the server saw.
  var outcome: Outcome
  var records: seq[Record]
  var problem = ""
  for round in 1 .. maxTries:
    if ws: outcome = await attemptWs(cfg, url)
    else: outcome = await attempt(cfg, url)
    records = s.take(record)
    problem = errorProblem(outcome, b)
    if problem.len > 0 or records.len != 1 or
        records[0].getOrDefault("hs") != "reset":
      break
    if round < maxTries: echo "note: alert lost to a reset, retrying ", label
  s.verdict(label, problem)
  s.verdict(label, recordProblem(records, b))

type Route = object
  ## One way of opening a TLS connection.
  name: string
  proxy: string         ## the server's proxy to go through, "" for none
  ws, unix: bool
  bounded: bool         ## with timeouts; see `config`

proc attemptVia(s: Suite, route: Route, client: Navi, b: Bad): Future[Outcome] {.async.} =
  if route.ws:
    result = await client.attemptWs(s.url(b.name, b.host, scheme = "wss"))
  elif route.unix:
    result = await client.attempt("https://" & b.host & "/")
  else:
    result = await client.attempt(s.url(b.name, b.host))

proc laterProblem(o: Outcome, b: Bad): string =
  ## The client side of a rejection by `verifyPeer` alone.
  if o.err.len == 0: return "ACCEPTED with status " & $o.status
  let wanted = case b.code
    of 62: "navi: certificate does not match host " & b.host
    of 64: "navi: certificate does not match IP " & b.host
    else: "navi: certificate verification failed for " & b.host &
          ": certificate verification failed: "
  let suffix = if b.code in [62, 64]: "" else: " (" & $b.code & ")"
  if not o.err.startsWith(wanted) or not o.err.endsWith(suffix) or
      (suffix.len == 0 and o.err != wanted):
    return "expected '" & wanted & suffix & "', got '" & o.err & "'"

proc checkResumed(s: Suite, route: Route, b: Bad): Future[void] {.async.} =
  ## Get a session for `b` with verification off, then resume it with verification on.
  ## `b.code` 0 is a good certificate, which must be accepted. Three checks.
  let label = "resumed-" & route.name & "-" & b.name
  let record = if route.unix: "unix-" & b.name else: b.name
  let wantStatus = if route.ws: 101 else: 200
  var primed, client, server: string
  for round in 1 .. maxTries:
    var clients: array[2, Navi]
    for verify in [false, true]:
      var cfg = s.config(verify = verify, ca = "", bounded = route.bounded)
      # Not through caFile, which is not loaded with verification off: the session
      # would then record "unknown issuer" instead of the one real defect.
      cfg.tls.caBundle = readFile(s.pki / "ca.crt")
      if route.proxy.len > 0:
        cfg.proxy = (if route.proxy == "proxy": "http" else: "socks5") & "://" & bareIp &
                    ":" & s.server[route.proxy]
      if route.unix: cfg.unixSocket = s.server["unix." & b.name]
      clients[ord(verify)] = newNavi(cfg)
    # Every client gets a session cache of its own, so lend the second the first's.
    let own = clients[1].config.tls.sessionCache
    clients[1].config.tls.sessionCache = clients[0].config.tls.sessionCache

    primed = servedProblem(await s.attemptVia(route, clients[0], b), s.take(record),
                           wantStatus)
    let outcome = await s.attemptVia(route, clients[1], b)
    let records = s.take(record)
    clients[1].config.tls.sessionCache = own
    for c in clients: await c.close()
    if route.proxy.len > 0:
      let tunnels = s.take(route.proxy)
      if tunnels.len != 2 and primed.len == 0:
        primed = "expected two tunnels, got " & $tunnels

    client = if b.code == 0: servedProblem(outcome, records, wantStatus)
             else: laterProblem(outcome, b)
    server =
      if records.len != 1: "expected one server record, got " & $records
      elif records[0].getOrDefault("hs") != "ok" or
          records[0].getOrDefault("reused") != "true":
        "the session was not resumed: " & $records[0]
      elif b.code != 0 and records[0].getOrDefault("app") != "0":
        "APPLICATION DATA SENT: " & $records[0]
      else: ""
    # As in `checkRejected`: only Windows, and only for what a reset took away from
    # the server's record. The rejection evicted the session, so start over.
    if client.len > 0 or records.len != 1 or records[0].getOrDefault("hs") != "reset":
      break
    if round < maxTries: echo "note: record lost to a reset, retrying ", label
  s.verdict(label & "-control", primed)
  s.verdict(label, client)
  s.verdict(label, server)

proc runResumed(s: Suite): Future[void] {.async.} =
  var routes = @[Route(name: "direct", bounded: true), Route(name: "unbounded"),
                 Route(name: "proxy", proxy: "proxy", bounded: true),
                 Route(name: "socks5", proxy: "socks5", bounded: true),
                 Route(name: "wss", ws: true, bounded: true)]
  if "unix.valid" in s.server: routes.add Route(name: "unix", unix: true, bounded: true)
  for route in routes:
    await s.checkResumed(route, Bad(name: "valid", host: dnsName))
    for name in pathCases: await s.checkResumed(route, bad(name))
  await s.checkResumed(routes[0], bad("wrong-ip"))

proc checkCrossRejected(s: Suite, name, oldRoot: string, code: int): Future[void] {.async.} =
  ## To whoever trusts only the old root, the weak signature or key counts.
  let b = known(Bad(name: name, host: bareIp, code: code, alert: "bad_certificate"))
  let target = s.url(name, bareIp)
  await s.checkServed(name & "-control", name, s.config(verify = false, ca = oldRoot), target)
  await s.checkRejected(name, name, b, s.config(ca = oldRoot), target)

proc runCases(s: Suite): Future[void] {.async.} =
  # A chain through an intermediate, by address and by name. SNI goes out for a
  # name and never for an address (RFC 6066 3).
  let hasIp6 = "port.valid-ip6" in s.server
  for (name, host, sni) in [("valid", bareIp, ""), ("valid", dnsName, dnsName),
                            ("valid-ip6", bareIp6, "")]:
    if name == "valid-ip6" and not hasIp6: continue   # the caller reports the gap
    let outcome = await attempt(s.config(), s.url(name, host))
    let records = s.take(name)
    s.verdict(name, servedProblem(outcome, records))
    let seen = if records.len == 1: records[0].getOrDefault("sni", "?") else: "?"
    s.verdict("sni", if seen == sni: "" else: "expected SNI '" & sni & "' for " &
                                             host & ", got '" & seen & "'")

  for b in badCases:
    let b = known(b)
    if b.host == bareIp6 and not hasIp6: continue
    let target = s.url(b.name, b.host)
    await s.checkServed(b.name & "-control", b.name, s.config(verify = false), target)
    await s.checkRejected(b.name, b.name, b, s.config(), target)

  # The same servers, accepted once the one thing wrong is no longer wrong.
  await s.checkServed("wrong-name-control", "wrong-name", s.config(),
                      s.url("wrong-name", bareIp))
  await s.checkServed("wrong-ip-control", "wrong-ip", s.config(),
                      s.url("wrong-ip", dnsName))
  await s.checkServed("untrusted-root-control", "untrusted-root-omitted",
                      s.config(ca = "rogue.crt"), s.url("untrusted-root-omitted", bareIp))
  when backend == "libressl":        # which wants a trust anchor to be a CA
    let trusted = await attempt(s.config(ca = "self-signed.crt"),
                                s.url("self-signed", bareIp))
    discard s.take("self-signed")
    s.verdict("self-signed-control", errorProblem(trusted, bad("self-signed")))
  else:
    await s.checkServed("self-signed-control", "self-signed",
                        s.config(ca = "self-signed.crt"), s.url("self-signed", bareIp))

  # A new root that the server sends cross-signed by an old, weak one. Whoever trusts the
  # new root needs nothing from the old one, trusted as well or not.
  for name in ["cross-sha1", "cross-weak-key"]:
    for (trusts, ca) in [("both", name & "-both.crt"), ("new", "new-root.crt")]:
      await s.checkServed(name & "-" & trusts, name, s.config(ca = ca), s.url(name, bareIp))
  await s.checkCrossRejected("cross-sha1", "old-root.crt", 68)

  # A client certificate goes to the server it is meant for. A server with the wrong
  # name is refused before it sees one: the record would then say "ok" and cert=true.
  for (name, verify) in [("mtls", true), ("mtls-wrong-name", false),
                         ("mtls-wrong-name", true)]:
    var cfg = s.config(verify = verify)
    cfg.tls.certFile = s.pki / "client-eku.pem"
    cfg.tls.keyFile = s.pki / "server.key"
    let target = s.url(name, dnsName)
    if name == "mtls-wrong-name" and verify:
      var b = bad("wrong-name")
      b.name = name
      await s.checkRejected(name, name, b, cfg, target)
    else:
      let outcome = await attempt(cfg, target)
      let records = s.take(name)
      var problem = servedProblem(outcome, records)
      if problem.len == 0 and records[0].getOrDefault("cert") != "true":
        problem = "no client certificate arrived: " & $records
      s.verdict(name & (if verify: "" else: "-control"), problem)

  # Through an HTTP CONNECT and a SOCKS5 proxy. The wrong-name certificate does cover
  # 127.0.0.1, the proxy's own address, so checking the proxy's identity instead of
  # the origin's would accept it.
  for (kind, scheme) in [("proxy", "http"), ("socks5", "socks5")]:
    for (name, verify) in [("valid", true), ("wrong-name", false), ("wrong-name", true),
                           ("expired", false), ("expired", true)]:
      let host = if name == "valid": dnsName else: bad(name).host
      let label = kind & "-" & name
      var cfg = s.config(verify = verify)
      cfg.proxy = scheme & "://" & bareIp & ":" & s.server[kind]
      if name == "valid": await s.checkServed(label, name, cfg, s.url(name, host))
      elif verify: await s.checkRejected(label, name, bad(name), cfg, s.url(name, host))
      else: await s.checkServed(label & "-control", name, cfg, s.url(name, host))
      # It went through the proxy, which was given the origin and nothing secret.
      let wanted = host & ":" & s.server["port." & name]
      let tunnels = s.take(kind)
      var problem = if tunnels.len in 1 .. maxTries: "" else: $tunnels
      for t in tunnels:
        if t.getOrDefault("hs") != "tunnel" or t.getOrDefault("path") != wanted or
            t.getOrDefault("secret") != "false":
          problem = $t
      if problem.len > 0: problem = "expected a tunnel to " & wanted & ", got " & problem
      s.verdict(kind & "-tunnel", problem)

  # wss, which has its own entry point.
  block:
    let outcome = await attemptWs(s.config(), s.url("valid", dnsName, scheme = "wss"))
    s.verdict("wss-valid", servedProblem(outcome, s.take("valid"), wantStatus = 101))
  for name in pathCases:
    let b = bad(name)
    let target = s.url(b.name, b.host, scheme = "wss")
    let control = await attemptWs(s.config(verify = false), target)
    s.verdict("wss-" & name & "-control",
              servedProblem(control, s.take(b.name), wantStatus = 101))
    await s.checkRejected("wss-" & name, b.name, b, s.config(), target, ws = true)

  # A good origin redirecting to a bad one: nothing may reach the second. The
  # control also shows Authorization being dropped, since the port differs.
  for name in pathCases:
    let b = bad(name)
    let label = "redirect-" & name
    let start = s.url("valid", bareIp) & "redirect?" & s.url(b.name, b.host) & "landed"
    let control = await attempt(s.config(verify = false), start)
    let first = s.take("valid")
    let landed = s.take(b.name)
    s.verdict(label & "-control",
      if control.err.len > 0 or control.status != 200: "outcome " & $control
      elif first.len != 1 or first[0].getOrDefault("secret") != "true":
        "first hop " & $first
      elif landed.len != 1 or landed[0].getOrDefault("path") != "/landed" or
          landed[0].getOrDefault("secret") != "false":
        "second hop " & $landed
      else: "")
    await s.checkRejected(label, b.name, b, s.config(), start)
    let hops = s.take("valid")   # it was the second origin that failed, not this one
    var problem = if hops.len in 1 .. maxTries: "" else: "first hop " & $hops
    for hop in hops:
      if hop.getOrDefault("hs") != "ok": problem = "first hop " & $hops
    s.verdict(label, problem)

  # Two clients in one process, verification off then on: neither the trust
  # decision nor the kept-alive connection of the first may leak into the second.
  for name in pathCases:
    let b = bad(name)
    let label = "two-clients-" & name
    let target = s.url(b.name, b.host) & "keep"
    let lax = newNavi(s.config(verify = false))
    for round in 1 .. 2:
      let outcome = await lax.attempt(target)
      s.verdict(label & "-control", servedProblem(outcome, s.take(b.name)))
    await s.checkRejected(label, b.name, b, s.config(), target)
    let again = await lax.attempt(target)   # and the second did not disturb the first
    s.verdict(label & "-control", servedProblem(again, s.take(b.name)))
    await lax.close()

  # No timeouts: the sync client then drives a blocking handshake in a loop of its
  # own. Nothing here bounds these, so the caller bounds the whole process.
  await s.checkServed("unbounded-valid", "valid", s.config(bounded = false),
                      s.url("valid", dnsName))
  for name in pathCases:
    let b = bad(name)
    await s.checkRejected("unbounded-" & name, b.name, b, s.config(bounded = false),
                          s.url(b.name, b.host))

  # TLS over a Unix socket is a separate connect path on the async backends.
  if "unix.valid" in s.server:
    var cfg = s.config()
    cfg.unixSocket = s.server["unix.valid"]
    await s.checkServed("unix-valid", "unix-valid", cfg, "https://" & dnsName & "/")
    for name in pathCases:
      let b = bad(name)
      let record = "unix-" & name
      let target = "https://" & b.host & "/"
      cfg = s.config(verify = false)
      cfg.unixSocket = s.server["unix." & name]
      await s.checkServed(record & "-control", record, cfg, target)
      cfg = s.config()
      cfg.unixSocket = s.server["unix." & name]
      await s.checkRejected(record, record, b, cfg, target)
    # The pins are checked there by a call of its own too, for a resumed session.
    cfg = s.config()
    cfg.unixSocket = s.server["unix.valid"]
    cfg.tls.pinnedKeys = @["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
    let outcome = await attempt(cfg, "https://" & dnsName & "/")
    let records = s.take("unix-valid")
    s.verdict("unix-pin-mismatch",
      if outcome.err.len == 0: "ACCEPTED with status " & $outcome.status
      elif "does not match any pin" notin outcome.err: "raised: " & outcome.err
      elif records.len != 1 or records[0].getOrDefault("app") != "0":
        "APPLICATION DATA SENT: " & $records
      else: "")

  await s.runResumed()

proc runWeak(s: Suite): Future[void] {.async.} =
  ## What navi itself has to refuse on a library without security levels (LibreSSL).
  ## Where the library decides, it depends on the level the platform configured.
  for b in [Bad(name: "weak-key", host: bareIp, code: 66, alert: "bad_certificate"),
            Bad(name: "weak-ca-key", host: bareIp, code: 67, alert: "bad_certificate")]:
    let target = s.url(b.name, b.host)
    await s.checkServed(b.name & "-control", b.name, s.config(verify = false), target)
    await s.checkRejected(b.name, b.name, known(b), s.config(), target)
  await s.checkCrossRejected("cross-weak-key", "weak-old-root.crt", 67)
  # The old LibreSSL still offers TLS 1.0 and 1.1. std/net's cipher list, which holds
  # nothing those can use, is what keeps them from being agreed on.
  let outcome = await attempt(s.config(), s.url("tls11", bareIp))
  let records = s.take("tls11")
  s.verdict("tls11",
    if outcome.err.len == 0: "ACCEPTED with status " & $outcome.status
    elif records.len != 1 or records[0].getOrDefault("app") != "0" or
        "no shared cipher" notin records[0].getOrDefault("detail").toLowerAscii:
      "expected no common version, got " & $records
    else: "")

proc runStoreReject(s: Suite, label: string): Future[void] {.async.} =
  ## The control for `store-accept`, and for SSL_CERT_FILE/DIR being ignored.
  let b = Bad(name: "valid", host: bareIp, code: 20, alert: "unknown_ca")
  await s.checkRejected(label, b.name, b, s.config(ca = ""),
                        s.url(b.name, b.host))

proc runStoreAccept(s: Suite): Future[void] {.async.} =
  await s.checkServed("store-accept", "valid", s.config(ca = ""), s.url("valid", bareIp))
  for name in ["untrusted-root", "expired"]:
    let b = bad(name)
    await s.checkRejected("store-" & name, name, b, s.config(ca = ""),
                          s.url(name, b.host))
  # caFile replaces the default roots, so a CA only they hold is not trusted.
  let b = Bad(name: "valid", host: bareIp, code: 20, alert: "unknown_ca")
  await s.checkRejected("store-replaced", b.name, b, s.config(ca = "rogue.crt"),
                        s.url(b.name, b.host))

proc main(): Future[void] {.async.} =
  let mode = paramStr(1)
  if mode == "library":     # which one the loader found, LibreSSL being 20000000
    {.cast(raises: [CatchableError]).}:
      echo toLowerAscii(toHex(getOpenSSLVersion(), 8))
    return
  let s = Suite(pki: paramStr(3))
  for line in lines(paramStr(2)):
    let eq = line.find('=')
    s.server[line[0 ..< eq]] = line[eq + 1 .. ^1]
  case mode
  of "cases": await s.runCases()
  of "weak": await s.runWeak()
  of "store-reject", "store-env-file", "store-env-dir": await s.runStoreReject(mode)
  of "store-accept": await s.runStoreAccept()
  else: quit("unknown mode " & mode, 3)
  let strays = s.ask("drain")
  s.verdict("strays", if strays.len == 0: "" else: "unexpected connections: " & $strays)
  # The caller checks these numbers: a run that stops early must not look clean.
  echo "tls_conformance [", backend, "] ", mode, ": ", s.passed, " passed, ",
       s.failed, " failed"
  if s.failed > 0: quit(1)

when defined(useAsync) or defined(useChronos):
  waitFor main()
else:
  main()
