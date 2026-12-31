## Test certificates and TLS peers for the certificate-rejection tests.
##
## Everything is generated when a test binary first asks for it, through the `openssl`
## on PATH (Git for Windows and the runners ship one), into a private temporary
## directory that is removed at exit: no key or certificate is ever committed. Dates in
## the past and future go through `openssl ca`, because `x509 -not_before` needs
## OpenSSL 3.4, and every subject comes from a config file, because an MSYS shell
## rewrites a `/CN=...` argument into a path.
import std/[atomics, dynlib, exitprocs, nativesockets, net, openssl, os, osproc, streams, strutils,
            tempfiles, monotimes, times]

type
  TestPki* = object
    dir*: string

  PeerKind* = enum
    pkTls          ## completes a handshake with the given certificate, sends one byte
                   ## (which carries any TLS 1.3 ticket along), then waits for the client
    pkTlsOnce      ## `pkTls` for the first client, `pkDrop` for the rest
    pkDrop         ## accepts TCP, then hangs up without speaking TLS
    pkStall        ## accepts TCP and never answers
    pkHttp         ## answers every http/1.1 request, all on one connection
    pkAskCert      ## `pkTls`, and asks for a client certificate, which it takes on trust
    # Those that send more records without application data than one call into OpenSSL
    # should take, until the client leaves:
    pkHelloFlood   ## HelloRequests instead of a ServerHello, for which it needs no key
    pkHopFlood     ## the same inside the session of an https:// proxy
    pkKeyFlood     ## one response over TLS 1.3, and `keyFloodRecords` KeyUpdates for the next
    pkAskFlood     ## as many after the handshake; each asks for one back, which it does not read
    pkHopBurst     ## an https:// proxy and the target behind it: a response after KeyUpdates,
                   ## all of it in one record of the proxy's session, and then silence

  PeerCtx = object
    fd: SocketHandle
    domain: Domain
    kind: PeerKind
    cert, key: string
    accepts, served, abandoned, requests, certs, drained, fault: ptr Atomic[int]
    stop: ptr Atomic[bool]

  TlsPeer* = ref object
    port*: int
    domain: Domain
    beside: seq[Socket]      ## keeps the port on the other family ours; see `startPeer`
    accepted, served, abandoned: Atomic[int]
    requests, certs, drained: Atomic[int]
    fault: Atomic[int]       ## why the thread gave up: an OS error, or `badCert`
    stop: Atomic[bool]
    thread: Thread[PeerCtx]

when defined(windows):
  from std/winlean import accept, recv, select, send, TFdSet, Timeval, FD_SET, FD_ZERO, FD_ISSET,
                          WSAEWOULDBLOCK
  # winlean lacks these two.
  var SO_RCVTIMEO {.importc, header: "winsock2.h".}: cint
  var SO_SNDTIMEO {.importc, header: "winsock2.h".}: cint
  var SO_CONDITIONAL_ACCEPT {.importc, header: "winsock2.h".}: cint
else:
  import std/posix
  # A peer that writes to a client which has just refused it takes a SIGPIPE, and
  # Nim's default handler turns that into an exit.
  signal(SIGPIPE, SIG_IGN)

# --- certificates --------------------------------------------------------

const goodSan = "DNS:localhost,IP:127.0.0.1,IP:::1"

proc run(pki: TestPki, args: varargs[string]) =
  ## Run openssl inside the PKI directory, so every path in a config is relative.
  let p = startProcess("openssl", workingDir = pki.dir, args = args,
                       options = {poUsePath, poStdErrToStdOut})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  doAssert code == 0, "openssl " & args.join(" ") & " failed:\n" & output

proc newKey(pki: TestPki, name: string) =
  pki.run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
          "-out", name & ".key")

proc writeReqConf(pki: TestPki, name, extensions: string) =
  writeFile(pki.dir / name & ".cnf", "[req]\nprompt = no\ndistinguished_name = dn\n" &
    "x509_extensions = ext\n[dn]\nCN = navi-test-" & name & "\n[ext]\n" & extensions)

proc selfSign(pki: TestPki, name, key, extensions: string) =
  pki.writeReqConf(name, extensions)
  pki.run("req", "-x509", "-new", "-sha256", "-days", "5", "-config", name & ".cnf",
          "-key", key & ".key", "-out", name & ".pem")

proc newCa(pki: TestPki, name: string) =
  pki.newKey(name)
  pki.selfSign(name, name, "basicConstraints = critical,CA:TRUE\n" &
               "keyUsage = critical,keyCertSign,cRLSign\n")

proc asn1Time(daysFromNow: int): string =
  (getTime().utc + initDuration(days = daysFromNow)).format("yyyyMMddHHmmss") & "Z"

proc issue(pki: TestPki, name, ca: string, fromDay, toDay: int, san: string) =
  ## A leaf signed by `ca`, valid from `fromDay` to `toDay` (relative to now). Every
  ## leaf shares one key; the subject is distinct because `openssl ca` records it.
  pki.writeReqConf(name, "basicConstraints = critical,CA:FALSE\n" &
    "keyUsage = critical,digitalSignature,keyEncipherment\n" &
    "extendedKeyUsage = serverAuth\nsubjectAltName = " & san & "\n")
  pki.run("req", "-new", "-sha256", "-config", name & ".cnf", "-key", "leaf.key",
          "-out", name & ".csr")
  pki.run("ca", "-batch", "-notext", "-config", "signing.cnf", "-cert", ca & ".pem",
          "-keyfile", ca & ".key", "-in", name & ".csr", "-out", name & ".pem",
          "-extfile", name & ".cnf", "-extensions", "ext",
          "-startdate", asn1Time(fromDay), "-enddate", asn1Time(toDay))

proc generate(): TestPki =
  result.dir = createTempDir("navi_test_pki_", "")   # mode 0700
  let dir = result.dir
  addExitProc(proc() =
    try: removeDir(dir)
    except OSError: discard)
  writeFile(dir / "signing.cnf", "[ca]\ndefault_ca = d\n[d]\ndatabase = index.txt\n" &
    "serial = serial\nnew_certs_dir = .\ndefault_md = sha256\npolicy = p\n" &
    "unique_subject = no\n[p]\ncommonName = supplied\n")
  writeFile(dir / "index.txt", "")
  writeFile(dir / "serial", "1000\n")
  result.newCa("ca")
  result.newCa("rogue")
  result.newKey("leaf")
  # One defect per certificate, so the code a client reports has one explanation.
  result.issue("valid", "ca", -1, 2, goodSan)
  result.issue("expired", "ca", -3, -1, goodSan)
  result.issue("notyet", "ca", 1, 2, goodSan)
  result.issue("wrongname", "ca", -1, 2, "DNS:wrong.invalid,IP:192.0.2.1")
  result.issue("untrusted", "rogue", -1, 2, goodSan)
  result.selfSign("selfsigned", "leaf", "subjectAltName = " & goodSan & "\n")

var pki: TestPki

proc testPki*(): TestPki =
  ## The certificates, generated once per process.
  if pki.dir.len == 0: pki = generate()
  pki

proc path*(pki: TestPki, name: string): string = pki.dir / name & ".pem"

# --- peers ---------------------------------------------------------------

const clientPatienceMs = 20_000
  ## How long a peer waits for a client to say something or hang up. A test never keeps
  ## a connection that long, so a client that does has leaked it.

proc limitReads(client: Socket) =
  ## Bound every blocking read and write on `client`, those inside OpenSSL included.
  for option in [SO_RCVTIMEO, SO_SNDTIMEO]:
    when defined(windows):
      setSockOptInt(client.getFd, SOL_SOCKET.int, option.int, clientPatienceMs)
    else:
      var limit = Timeval(tv_sec: posix.Time(clientPatienceMs div 1000))
      if setsockopt(client.getFd, SOL_SOCKET, option, addr limit,
                    SockLen(sizeof(limit))) != 0: raiseOSError(osLastError())

# --- floods ----------------------------------------------------------------

type KeyFloodApi = object
  ## OpenSSL 1.1.1 has these; LibreSSL, which macOS loads by default, does not.
  keyUpdate: proc(ssl: SslPtr, kind: cint): cint {.cdecl, gcsafe, raises: [].}
  setWbio: proc(ssl: SslPtr, bio: BIO) {.cdecl, gcsafe, raises: [].}
  padTo: proc(ctx: SslCtx, size: csize_t): cint {.cdecl, gcsafe, raises: [].}

proc keyFloodApi(): KeyFloodApi =
  let lib = loadLibPattern(DLLSSLName)
  if lib.isNil: return
  result.keyUpdate = cast[typeof(result.keyUpdate)](lib.symAddr("SSL_key_update"))
  result.setWbio = cast[typeof(result.setWbio)](lib.symAddr("SSL_set0_wbio"))
  result.padTo = cast[typeof(result.padTo)](lib.symAddr("SSL_CTX_set_block_padding"))

proc canFloodKeys*(): bool =
  ## Whether the loaded library lets a server do what `pkKeyFlood` does.
  let api = keyFloodApi()
  not (api.keyUpdate.isNil or api.setWbio.isNil or api.padTo.isNil)

proc keyUpdates*(ssl: SslPtr, count: int, ask = false): string =
  ## The records of `count` KeyUpdates of the server `ssl`, whose handshake is over, which
  ## `ask` the client for one of its own. What it writes goes nowhere from now on.
  let api = keyFloodApi()
  let sink = bioNew(bioSMem())
  api.setWbio(ssl, sink)
  var chunk = newString(1 shl 20)
  for i in 1 .. count:
    doAssert api.keyUpdate(ssl, cint(ord(ask))) == 1 and sslDoHandshake(ssl) == 1
    if i mod 256 == 0 or i == count:
      while (let n = bioRead(sink, cast[cstring](addr chunk[0]), chunk.len.cint); n > 0):
        result.add chunk[0 ..< n]

const
  keyFloodRecords = 40_000
  keyFloodRecordBytes = 2048     ## mostly padding, so that they do not fit in any buffer
  helloRequests = "\x16\x03\x03\x00\x04\x00\x00\x00\x00".repeat(20_000)
    ## more in one go than a client reads at once, so that there is always more for it

proc sendAll(client: Socket, data: string): bool =
  ## Whether the client took all of `data`. Not `Socket.send`, which knows no partial
  ## write. In pieces, as Windows accepts one write of any size whole while its buffer has
  ## room, and all of a flood would then be gone before the client has read any of it.
  var off = 0
  while off < data.len:
    let n = send(client.getFd, cast[cstring](data[off].addr), min(data.len - off, 16384).cint, 0'i32)
    if n <= 0: return false
    off += n.int
  true

proc floods(client: Socket, start: MonoTime) =
  ## HelloRequests until the client has left, or should have.
  while (getMonoTime() - start).inMilliseconds < clientPatienceMs and
        client.sendAll(helloRequests): discard

proc serveBurst(ctx: SslContext, outer: Socket) =
  ## What `pkHopBurst` does once `outer`, its session as a proxy, is a tunnel.
  let ssl = SSL_new(ctx.context)
  defer: SSL_free(ssl)
  let input = bioNew(bioSMem())
  let output = bioNew(bioSMem())
  sslSetBio(ssl, input, output)
  sslSetAcceptState(ssl)
  var buf: array[16_000, char]           # fits in one record
  proc flush() =
    let n = bioRead(output, cast[cstring](addr buf[0]), buf.len.cint)
    if n > 0: outer.send(buf[0 ..< n].join, flags = {})
  template until(done: bool) =
    while not done:
      flush()
      var byte: char
      if outer.recv(addr byte, 1) != 1: raise newException(IOError, "the client hung up")
      discard bioWrite(input, cast[cstring](addr byte), 1)
  until sslDoHandshake(ssl) == 1
  until SSL_read(ssl, addr buf[0], buf.len) > 0
  flush()
  let api = keyFloodApi()
  for _ in 1 .. 200: doAssert api.keyUpdate(ssl, 0) == 1 and sslDoHandshake(ssl) == 1
  let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
  doAssert SSL_write(ssl, answer.cstring, answer.len.cint) == answer.len
  flush()

proc serveTls(ctx: SslContext, client: Socket, peer: PeerCtx): tuple[shook, left: bool] =
  ## Answer one client: handshake, then hold the connection until it hangs up. Tells
  ## whether the handshake completed and whether the client ever left. A failure is the
  ## client's verdict on the certificate, which the client side of the test asserts.
  var byte = '.'
  let start = getMonoTime()
  try:
    client.limitReads()
    if peer.kind == pkHelloFlood: client.floods(start)
    else:
      ctx.wrapConnectedSocket(client, handshakeAsServer)
      result.shook = true
      case peer.kind
      of pkHttp:
        while (let line = client.recvLine(); line.len > 0):
          if line == "\r\n":
            discard peer.requests[].fetchAdd(1)
            client.send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", flags = {})
      of pkHopFlood:
        while client.recvLine() notin ["\r\n", ""]: discard
        client.send("HTTP/1.1 200 OK\r\n\r\n", flags = {})
        discard client.recv(addr byte, 1)      # anything sooner is no part of the tunnel
        while (getMonoTime() - start).inMilliseconds < clientPatienceMs:
          client.send(helloRequests, flags = {})   # or it goes on without the client
      of pkHopBurst:
        while client.recvLine() notin ["\r\n", ""]: discard
        client.send("HTTP/1.1 200 OK\r\n\r\n", flags = {})
        ctx.serveBurst(client)
        while client.recv(addr byte, 1) > 0: discard
      of pkKeyFlood, pkAskFlood:
        # Encrypting the flood takes longer than a client that is to time out waits.
        if peer.kind == pkKeyFlood:
          while client.recvLine() notin ["\r\n", ""]: discard
          client.send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", flags = {})
        let flood = client.sslHandle.keyUpdates(keyFloodRecords, peer.kind == pkAskFlood)
        if peer.kind == pkKeyFlood:
          discard peer.requests[].fetchAdd(1)
          if recv(client.getFd, cast[cstring](addr byte), 1, 0'i32) != 1: return
        if client.sendAll(flood):
          discard peer.drained[].fetchAdd(1)
        while recv(client.getFd, cast[cstring](addr byte), 1, 0'i32) > 0: discard
      else:
        discard client.send(addr byte, 1)
        while client.recv(addr byte, 1) > 0: discard
  except CatchableError:
    discard
  result.left = (getMonoTime() - start).inMilliseconds < clientPatienceMs

proc acceptFrom(listener: Socket, domain: Domain): Socket =
  ## Accept one client, without asking for its address. std/net's `accept` always asks,
  ## with room for a 16-byte `SockAddr`. An IPv6 peer needs 28, and Winsock then fails
  ## the call with WSAEFAULT and drops the client, where POSIX only truncates. Both
  ## allow the address to be left out.
  while true:
    let fd = accept(listener.getFd, nil, nil)
    if fd != osInvalidSocket: return newSocket(fd, domain, SOCK_STREAM, IPPROTO_TCP)
    let err = osLastError()
    # A client that hung up while still in the backlog says nothing about the listener.
    if not {SocketFlag.SafeDisconn}.isDisconnectionError(err): raiseOSError(err)

const badCert = -1

var certsSeen {.threadvar.}: ptr Atomic[int]

proc takeAnyCert(preverified: int, store: pointer): int {.cdecl.} =
  ## Runs only if the client has sent a certificate, for each problem with it and once if
  ## there is none.
  discard certsSeen[].fetchAdd(1)
  1

proc servePeer(ctx: PeerCtx) {.thread.} =
  ## Serve clients until told to stop. Nothing may escape: an exception that leaves a
  ## thread ends the whole test process.
  {.cast(gcsafe).}:
    let server = newSocket(ctx.fd, ctx.domain, SOCK_STREAM, IPPROTO_TCP)
    var tls: SslContext
    var held: seq[Socket]
    var shaken = false
    try:
      if ctx.cert.len > 0:
        tls = newContext(verifyMode = CVerifyNone, certFile = ctx.cert,
                         keyFile = ctx.key)
        if ctx.kind == pkAskCert:
          certsSeen = ctx.certs
          SSL_CTX_set_verify(tls.context, SSL_VERIFY_PEER, takeAnyCert)
        elif ctx.kind in {pkKeyFlood, pkAskFlood}:
          discard keyFloodApi().padTo(tls.context, csize_t(keyFloodRecordBytes))
      while true:
        let client = server.acceptFrom(ctx.domain)
        if ctx.stop[].load:              # the connection `stop` unblocks us with
          client.close()
          break
        discard ctx.accepts[].fetchAdd(1)
        if ctx.kind == pkStall: held.add client
        elif ctx.kind == pkDrop or (ctx.kind == pkTlsOnce and shaken): client.close()
        else:
          let (shook, left) = serveTls(tls, client, ctx)
          shaken = shaken or shook
          if not left: discard ctx.abandoned[].fetchAdd(1)
          # The close_notify can fail on a client that is already gone; the fd is
          # closed either way.
          try: client.close()
          except CatchableError: discard
          discard ctx.served[].fetchAdd(1)
    except OSError as e: ctx.fault[].store(e.errorCode.int)      # reported by `stop`
    except CatchableError: ctx.fault[].store(badCert)
    for client in held: client.close()
    server.close()
    if not tls.isNil: tls.destroyContext()

# --- ports ---------------------------------------------------------------
#
# Suites run in parallel and other processes take ephemeral ports all the time, so a
# port nobody was using a moment ago proves nothing. Every peer therefore holds its port
# on both loopback families for as long as it lives: a client dialling `localhost`
# meets either what the test put there or a socket that refuses it, never a stranger.

proc loopback(domain: Domain): string =
  if domain == Domain.AF_INET6: "::1" else: "127.0.0.1"

proc otherFamily*(domain: Domain): Domain =
  if domain == Domain.AF_INET: Domain.AF_INET6 else: Domain.AF_INET

proc isTaken(e: ref OSError): bool =
  ## Whether a bind failed because somebody else has the port.
  when defined(windows):
    e.errorCode in [10048'i32, 10013]    # WSAEADDRINUSE; WSAEACCES: held exclusively
  else:
    e.errorCode == EADDRINUSE

proc bindOn(domain: Domain, port: int): Socket =
  ## A socket that holds `port` on `domain`'s loopback without listening.
  result = newSocket(domain, SOCK_STREAM, IPPROTO_TCP)
  try: result.bindAddr(Port(port), loopback(domain))
  except OSError:
    result.close()
    raise

proc refuseClients(holder: Socket, domain: Domain): seq[Socket] =
  ## Make connects to the port `holder` is bound to fail at once, for as long as the
  ## returned sockets stay open. A bound socket does that by itself except on macOS,
  ## which leaves a SYN to one unanswered. A connected one is refused there, and holds
  ## the port just as well.
  result = @[holder]
  when defined(macosx):
    let sink = bindOn(domain, 0)
    result.add sink
    sink.listen(1)
    holder.connect(loopback(domain), sink.getLocalAddr()[1])

proc hasIpv6Loopback*(): bool =
  try:
    bindOn(Domain.AF_INET6, 0).close()
    true
  except OSError as e:
    e.isTaken                            # no port free right now, but there is IPv6

proc reservePort(domain: Domain): tuple[own, other: Socket, port: int] =
  ## One port held on `domain`'s loopback and on the other family's. `other` is nil on
  ## a host without IPv6.
  var rejected: seq[Socket]      # kept until the end, so none is handed out twice
  defer:
    for socket in rejected: socket.close()
  for _ in 1 .. 200:
    try:
      result.own = bindOn(domain, 0)
    except OSError as e:
      if not e.isTaken: raise
      os.sleep(20)               # every ephemeral port is in use: wait for one
      continue
    result.port = result.own.getLocalAddr()[1].int
    if domain == Domain.AF_INET and not hasIpv6Loopback(): return
    try:
      result.other = bindOn(otherFamily(domain), result.port)
      return
    except OSError as e:
      rejected.add result.own
      if not e.isTaken: raise
  raiseAssert "no port was free on both loopback families"

# --- peers, as the tests use them ----------------------------------------

var running: seq[TlsPeer]
  ## Every peer whose thread has not been joined. A peer thread works on memory its
  ## `TlsPeer` owns, so this reference, not the test's, has to be the last one: a test
  ## that raises drops its own while the thread is still going.

proc start(listener: Socket, domain: Domain, port: int, kind: PeerKind,
           cert: string, beside: seq[Socket] = @[]): TlsPeer =
  let pki = testPki()
  listener.listen()
  result = TlsPeer(port: port, domain: domain, beside: beside)
  running.add result
  createThread(result.thread, servePeer, PeerCtx(fd: listener.getFd, domain: domain,
    kind: kind, cert: (if cert.len > 0: pki.path(cert) else: ""),
    key: pki.dir / "leaf.key", accepts: addr result.accepted, served: addr result.served,
    abandoned: addr result.abandoned, requests: addr result.requests,
    certs: addr result.certs, drained: addr result.drained, fault: addr result.fault, stop: addr result.stop))

proc startPeer*(kind: PeerKind, cert = "", domain = Domain.AF_INET): TlsPeer =
  ## A peer on `domain`'s loopback. The same port on the other family refuses clients.
  let (own, other, port) = reservePort(domain)
  start(own, domain, port, kind, cert,
        if other.isNil: @[] else: other.refuseClients(otherFamily(domain)))

proc startPeerPair*(v4, v6: PeerKind, certV4 = "", certV6 = ""): (TlsPeer, TlsPeer) =
  ## Two peers on the same port, one per loopback family: the two addresses a client
  ## dialling `localhost` falls back between.
  let (l4, l6, port) = reservePort(Domain.AF_INET)
  (start(l4, Domain.AF_INET, port, v4, certV4), start(l6, Domain.AF_INET6, port, v6, certV6))

when defined(windows):
  proc stallConnects(listener: Socket, domain: Domain, port: int): seq[Socket] =
    ## Make connects to `port`, which `listener` is bound to, hang. Winsock resets what
    ## a full backlog cannot take, but a listener with SO_CONDITIONAL_ACCEPT leaves
    ## every SYN unanswered until a WSAAccept callback decides, and none ever will.
    listener.getFd.setSockOptInt(SOL_SOCKET.int, SO_CONDITIONAL_ACCEPT.int, 1)
    listener.listen()          # after the option, which a listening socket refuses
    # See that it does. A refused connect takes Windows about 2 s (it retries the SYN),
    # so only one still undecided well after that is stalled. Failure shows in the
    # except set alone, where std/net's timed `connect` does not look.
    let probe = newSocket(domain, SOCK_STREAM, IPPROTO_TCP)
    defer: probe.close()
    probe.getFd.setBlocking(false)
    try: probe.connect(loopback(domain), Port(port))
    except OSError as e:
      if e.errorCode != winlean.WSAEWOULDBLOCK: raise
    var connected, failed: TFdSet
    FD_ZERO(connected)
    FD_ZERO(failed)
    FD_SET(probe.getFd, connected)
    FD_SET(probe.getFd, failed)
    var limit = Timeval(tv_sec: 5)
    let decided = winlean.select(0, nil, addr connected, addr failed, addr limit)
    if decided < 0: raiseOSError(osLastError())
    doAssert decided == 0, "a connect to a listener that accepts nothing was " &
      (if FD_ISSET(probe.getFd, failed) != 0: "refused" else: "accepted") &
      ", so it would not stall"
else:
  proc stallConnects(listener: Socket, domain: Domain, port: int): seq[Socket] =
    ## Make connects to `port`, which `listener` is bound to, hang for as long as the
    ## returned sockets stay open: nobody accepts and the backlog is full, so Linux and
    ## macOS drop the next SYN.
    listener.listen(1)
    for _ in 1 .. 16:
      let filler = newSocket(domain, SOCK_STREAM, IPPROTO_TCP)
      result.add filler
      try: filler.connect(loopback(domain), Port(port), timeout = 200)
      except TimeoutError: return
    raiseAssert "the backlog never filled up, so a connect would not stall"

proc startPeerBesideStall*(domain: Domain, cert: string): TlsPeer =
  ## A TLS peer on `domain`'s loopback, with connects to the other family hanging.
  let (own, other, port) = reservePort(domain)
  let held = other.stallConnects(otherFamily(domain), port)
  start(own, domain, port, pkTls, cert, @[other] & held)

proc accepts*(peer: TlsPeer): int = peer.accepted.load

proc served*(peer: TlsPeer): int =
  ## Clients a `pkTls` peer is done with: each hung up, or refused the certificate.
  peer.served.load

proc requests*(peer: TlsPeer): int = peer.requests.load
  ## What a `pkHttp` peer has answered. 1 for a `pkKeyFlood` peer whose flood is ready.

proc sawClientCert*(peer: TlsPeer): bool = peer.certs.load > 0
  ## Whether a client has shown a `pkAskCert` peer its certificate.

proc floodTaken*(peer: TlsPeer): bool = peer.drained.load > 0
  ## Whether a client has read all that a `pkKeyFlood` or `pkAskFlood` peer sends.

proc join(peer: TlsPeer) =
  ## End the peer's thread and only then let go of what it was using.
  peer.stop.store(true)
  let poke = newSocket(peer.domain, SOCK_STREAM, IPPROTO_TCP)
  try: poke.connect(loopback(peer.domain), Port(peer.port))
  except CatchableError: discard
  poke.close()
  joinThread(peer.thread)
  for socket in peer.beside: socket.close()
  running.delete(running.find(peer))

proc trouble(peer: TlsPeer): string =
  ## What went wrong on the peer's side, "" for nothing. Read it after `join`.
  let fault = peer.fault.load
  if fault == badCert: "the test server could not load its certificate"
  elif fault != 0: "the test server gave up: " & osErrorMsg(OSErrorCode(fault))
  elif peer.abandoned.load > 0:
    "a client neither spoke nor hung up for " & $clientPatienceMs &
      " ms: its connection was leaked"
  else: ""

proc stop*(peer: TlsPeer) =
  ## End the peer, and fail the test if the peer itself had trouble.
  peer.join()
  let trouble = peer.trouble
  doAssert trouble.len == 0, trouble

proc leftovers*(): int = running.len
  ## Peers that were started and not stopped yet.

proc stopLeftovers*() =
  ## End the peers a test that raised never got to stop, so none outlives it. For the
  ## teardown of every suite that starts one. Trouble is only printed: the test has
  ## failed for a reason of its own, which this must not hide.
  while running.len > 0:
    let peer = running[^1]
    peer.join()
    if peer.trouble.len > 0: echo "  leftover peer: ", peer.trouble
