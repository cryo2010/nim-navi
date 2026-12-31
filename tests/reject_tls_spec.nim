## Shared spec: what a client reports when it refuses a server's certificate (#481),
## and which failure it reports when a host has several addresses. Instantiated by
## test_tls_reject.nim (sync), test_tls_reject_async.nim and test_tls_reject_chronos.nim:
## each imports its own backend, defines `backendName`, the `HandshakeFailure` type that
## backend raises, and a blocking `dial` that connects (with a proxy: for an http target)
## and hangs up, then `include`s this. Not named `t*`, so the runner does not compile it alone.

proc trusting(ca = "ca"): TlsConfig =
  result = defaultTls()
  result.caFile = testPki().path(ca)

proc failure(host: string, port: int, cfg: TlsConfig, connectMs = 0): ref CatchableError =
  ## What dialling fails with; nil when it connects.
  try: dial(host, port, cfg, connectMs)
  except CatchableError as e: result = e

proc proxyFailure(proxy: ProxyTarget, connectMs = 0): ref CatchableError =
  ## What reaching an http target through `proxy` fails with; nil when it connects.
  try: dial("target.invalid", 80, trusting(), connectMs, proxy)
  except CatchableError as e: result = e

proc isRejection(e: ref CatchableError, host: string, code: int): bool =
  ## Whether `e` is this backend's handshake failure, naming `host` and X509 `code`.
  if e.isNil: return false
  result = e of HandshakeFailure and
    e.msg.startsWith("navi: TLS handshake failed for " & host &
                     ": certificate verification failed: ") and
    "(" & $code & ")" in e.msg
  if not result: echo "  got ", e.name, ": ", e.msg

proc resolves(host: string): bool =
  try: lookUp(host).ips.len > 0
  except CatchableError: false

proc dualHomed(): bool =
  ## Whether `localhost` gives the two addresses a fallback needs. On a host without
  ## them the case is reported as skipped, not as passed; CI has them, and must not
  ## drop these cases quietly if that ever changes.
  result = hasIpv6Loopback() and lookUp("localhost").ips.len >= 2
  if not result:
    doAssert getEnv("CI").len == 0,
      "localhost is single-homed here, so CI would skip the address fallback tests"
    echo "  note: localhost is single-homed here"

proc firstFamily(): Domain =
  ## The family of the `localhost` address that is dialled first.
  if ':' in lookUp("localhost").ips[0]: Domain.AF_INET6 else: Domain.AF_INET

when defined(posix):
  import std/posix
  proc openFds(): int =
    for fd in 0.cint ..< 1024.cint:
      if fcntl(fd, F_GETFD) != -1: inc result

suite "certificate rejection, " & backendName:
  teardown: stopLeftovers()

  test "a valid certificate should be accepted by address and by name":
    let peer = startPeer(pkTls, "valid")
    check failure("127.0.0.1", peer.port, trusting()).isNil
    check failure("localhost", peer.port, trusting()).isNil
    peer.stop()

  test "each defect should be reported with its own X509 code":
    for (cert, code) in {"expired": 10, "notyet": 9, "untrusted": 20,
                         "selfsigned": 18, "wrongname": 64}:
      checkpoint cert
      let peer = startPeer(pkTls, cert)
      let e = failure("127.0.0.1", peer.port, trusting())
      check e.isRejection("127.0.0.1", code)
      check e.isCertRejection
      check "navi-test-" notin e.msg      # nothing out of the peer's certificate
      # The same server is fine once verification is off, so the certificate was the
      # only thing wrong with it.
      check failure("127.0.0.1", peer.port, TlsConfig(insecureSkipVerify: true)).isNil
      peer.stop()

  test "a DNS name mismatch should be reported as one":
    let peer = startPeer(pkTls, "wrongname")
    check failure("localhost", peer.port, trusting()).isRejection("localhost", 62)
    peer.stop()

  test "a host with a trailing dot should be verified by its name":
    if not resolves("localhost."): skip()
    else:
      for (cert, ok) in {"valid": true, "wrongname": false}:
        let peer = startPeer(pkTls, cert)
        let e = failure("localhost.", peer.port, trusting())
        if ok: check e.isNil
        else: check e.isRejection("localhost.", 62)
        peer.stop()

  test "a verify callback that fails should reject the certificate, whatever it raises":
    for how in ["index", "raise"]:
      let peer = startPeer(pkTls, "valid")
      var cfg = trusting()
      cfg.verifyCallback = proc(leafDer: string): bool =
        if how == "raise": raise newException(KeyError, "no such key")
        let at = leafDer.len + 1
        leafDer[at] == 'x'
      let e = failure("127.0.0.1", peer.port, cfg)
      if how == "raise": check e of KeyError
      else: check e of ValueError and "verify callback failed" in e.msg
      check e.isCertRejection
      peer.stop()                       # fails if the connection was left open

  test "a server that the pins or the callback refuse should not learn who the client is":
    # Refused after the handshake, it would have the client's certificate already (#637).
    let pki = testPki()
    for how in ["pin", "callback", "raise"]:
      for skip in [false, true]:
        for version in [tls12, tlsDefault]:
          checkpoint how & ", insecureSkipVerify " & $skip & ", at most " & $version
          let peer = startPeer(pkAskCert, if skip: "untrusted" else: "valid")
          var cfg = trusting()
          cfg.insecureSkipVerify = skip
          cfg.maxVersion = version
          cfg.certFile = pki.path("valid")
          cfg.keyFile = pki.dir / "leaf.key"
          case how
          of "pin": cfg.pinnedKeys = @["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
          of "raise":
            cfg.verifyCallback = proc(leafDer: string): bool =
              raise newException(KeyError, "no such key")
          else: cfg.verifyCallback = proc(leafDer: string): bool = false
          let e = failure("127.0.0.1", peer.port, cfg)
          check e.isCertRejection
          case how
          of "pin": check e of ValueError and "does not match any pin for 127.0.0.1" in e.msg
          of "raise": check e of KeyError and "no such key" in e.msg
          else: check e of ValueError and "verify callback rejected" in e.msg
          # The same server gets the certificate from a client that accepts it, whose
          # callback runs once.
          var calls = 0
          cfg.pinnedKeys = @[]
          cfg.verifyCallback = proc(leafDer: string): bool =
            inc calls
            leafDer.len > 0
          let refusedOnly = not peer.sawClientCert
          check refusedOnly
          check failure("127.0.0.1", peer.port, cfg).isNil
          check calls == 1
          peer.stop()
          check peer.sawClientCert

  test "a peer that hangs up should not be reported as a certificate problem":
    let peer = startPeer(pkDrop)
    let e = failure("127.0.0.1", peer.port, trusting())
    check not e.isNil
    if not e.isNil:
      check "certificate" notin e.msg
      check not e.isCertRejection
    peer.stop()

suite "a session cached with verification off, " & backendName:
  teardown: stopLeftovers()

  proc resuming(verify: bool, cache: RootRef): TlsConfig =
    ## The CA goes in through caBundle, which is loaded even with verification off, so
    ## the session records what is really wrong with the certificate and nothing else.
    result = TlsConfig(insecureSkipVerify: not verify, resumeSessions: true,
                       sessionCache: cache, caBundle: readFile(testPki().path("ca")))
    result.maxVersion = tls12      # the session is then cached inside the handshake

  test "it should not satisfy verification later":
    for (cert, needle) in {"expired": "(10)", "untrusted": "(20)", "selfsigned": "(18)",
                           "wrongname": "certificate does not match IP 127.0.0.1"}:
      checkpoint cert
      let cache = newTlsSessionCache()
      let peer = startPeer(pkTls, cert)
      let origin = "127.0.0.1:" & $peer.port
      check failure("127.0.0.1", peer.port, resuming(false, cache)).isNil
      check cache.hasSession(origin)
      let e = failure("127.0.0.1", peer.port, resuming(true, cache))
      check e.isCertRejection
      if not e.isNil:
        check needle in e.msg
        # A full handshake would have been refused halfway. This one completed, so the
        # session was resumed and only the check that follows stood in the way.
        check "TLS handshake failed" notin e.msg
      check not cache.hasSession(origin)       # and it is not offered again
      peer.stop()
      cache.close()

  test "a valid certificate's session should still be resumed":
    let cache = newTlsSessionCache()
    let peer = startPeer(pkTls, "valid")
    check failure("127.0.0.1", peer.port, resuming(false, cache)).isNil
    check cache.sessionCount == 1
    check failure("127.0.0.1", peer.port, resuming(true, cache)).isNil
    peer.stop()
    cache.close()

  test "a resumed session should not get past the pins or the callback":
    let peer = startPeer(pkTls, "valid")
    for how in ["pin", "callback"]:
      checkpoint how
      let cache = newTlsSessionCache()
      let origin = "127.0.0.1:" & $peer.port
      var cfg = resuming(true, cache)
      cfg.verifyCallback = proc(leafDer: string): bool = true
      check failure("127.0.0.1", peer.port, cfg).isNil
      check cache.hasSession(origin)
      if how == "callback": cfg.verifyCallback = proc(leafDer: string): bool = false
      else: cfg.pinnedKeys = @["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
      check failure("127.0.0.1", peer.port, cfg).isCertRejection
      check not cache.hasSession(origin)
      cache.close()
    peer.stop()

  test "its verdict should not be blamed for an unrelated failure":
    # Presenting the session copies its verify result into the new connection, which
    # this peer then drops.
    let cache = newTlsSessionCache()
    let peer = startPeer(pkTlsOnce, "expired")
    check failure("127.0.0.1", peer.port, resuming(false, cache)).isNil
    check cache.sessionCount == 1
    let e = failure("127.0.0.1", peer.port, resuming(true, cache))
    check not e.isNil
    if not e.isNil:
      check "certificate" notin e.msg
      check not e.isCertRejection
    peer.stop()
    cache.close()

suite "address fallback after a certificate rejection, " & backendName:
  teardown: stopLeftovers()

  test "a later refused connect should not replace the rejection":
    if not dualHomed(): skip()
    else:
      for domain in [Domain.AF_INET, Domain.AF_INET6]:
        checkpoint $domain
        let peer = startPeer(pkTls, "expired", domain)
        check failure("localhost", peer.port, trusting()).isRejection("localhost", 10)
        peer.stop()

  test "a later broken handshake should not replace the rejection":
    if not dualHomed(): skip()
    else:
      for badOnV4 in [true, false]:
        checkpoint "expired on v4: " & $badOnV4
        let (v4, v6) =
          if badOnV4: startPeerPair(pkTls, pkDrop, certV4 = "expired")
          else: startPeerPair(pkDrop, pkTls, certV6 = "expired")
        check failure("localhost", v4.port, trusting()).isRejection("localhost", 10)
        check v4.accepts >= 1 and v6.accepts >= 1    # both really were tried
        v4.stop()
        v6.stop()

  test "a later good address should still be reached":
    if not dualHomed(): skip()
    else:
      var rejections = 0
      for badOnV4 in [true, false]:
        checkpoint "expired on v4: " & $badOnV4
        let (v4, v6) =
          if badOnV4: startPeerPair(pkTls, pkTls, "expired", "valid")
          else: startPeerPair(pkTls, pkTls, "valid", "expired")
        check failure("localhost", v4.port, trusting()).isNil
        rejections += (if badOnV4: v4 else: v6).accepts
        v4.stop()
        v6.stop()
      check rejections >= 1        # one of the two orders met the bad address first

  test "the connect timeout should still win over an earlier rejection":
    if not dualHomed(): skip()
    else:
      # The bad certificate goes on the address dialled first: the other way round the
      # stall alone uses the time up, and no rejection was there to win over.
      let (v4, v6) =
        if firstFamily() == Domain.AF_INET: startPeerPair(pkTls, pkStall, certV4 = "expired")
        else: startPeerPair(pkStall, pkTls, certV6 = "expired")
      let (bad, stalled) = if firstFamily() == Domain.AF_INET: (v4, v6) else: (v6, v4)
      # As below, both have to happen before the deadline for this to test anything.
      for connectMs in [700, 3000, 15_000]:
        let e = failure("localhost", bad.port, trusting(), connectMs)
        check e of naviresp.TimeoutError
        if bad.served > 0 and stalled.accepts > 0: break
      check bad.served > 0
      check stalled.accepts > 0
      v4.stop()
      v6.stop()

  test "a timeout while connecting to a later address should stay a timeout":
    # Unlike above, the deadline passes in the second TCP race, not in a handshake.
    if not dualHomed(): skip()
    else:
      let peer = startPeerBesideStall(firstFamily(), "expired")
      # The certificate has to be refused before the deadline for this to test
      # anything, so a machine too busy for that gets a longer one.
      for connectMs in [700, 3000, 15_000]:
        let e = failure("localhost", peer.port, trusting(), connectMs)
        check e of naviresp.TimeoutError
        if peer.served > 0: break
      check peer.served > 0
      peer.stop()

  test "a proxy address that does not answer should not hold up the next one":
    if not dualHomed(): skip()
    else:
      # The address dialled first hangs, and the proxy listens on the other one.
      let peer = startPeerBesideStall(otherFamily(firstFamily()), "valid")
      let proxy = ProxyTarget(kind: pkHttp, host: "localhost", port: peer.port)
      check proxyFailure(proxy, connectMs = 5000).isNil   # nobody else can accept
      peer.stop()

  test "a proxy address whose handshake fails should give way to the next one":
    if not dualHomed(): skip()
    else:
      var rejections = 0
      for badOnV4 in [true, false]:
        checkpoint "expired on v4: " & $badOnV4
        let (v4, v6) =
          if badOnV4: startPeerPair(pkTls, pkTls, "expired", "valid")
          else: startPeerPair(pkTls, pkTls, "valid", "expired")
        check proxyFailure(ProxyTarget(kind: pkHttp, tls: true, host: "localhost",
                                       port: v4.port)).isNil
        rejections += (if badOnV4: v4 else: v6).accepts
        v4.stop()
        v6.stop()
      check rejections >= 1        # one of the two orders met the bad address first

  test "a rejected connect should hand back its sockets":
    when defined(posix):
      if not dualHomed(): skip()
      else:
        let peer = startPeer(pkTls, "expired")
        check not failure("localhost", peer.port, trusting()).isNil  # opens the loop
        let before = openFds()
        for _ in 1 .. 10:
          check not failure("localhost", peer.port, trusting()).isNil
        # The peer closes its own end on its own thread, so give it a moment.
        var after = openFds()
        for _ in 1 .. 1000:
          if after <= before: break
          os.sleep(20)
          after = openFds()
        check after <= before
        peer.stop()
    else:
      skip()
