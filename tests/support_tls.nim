## Test certificates and TLS peers for the certificate-rejection tests.
##
## Everything is generated when a test binary first asks for it, through the `openssl`
## on PATH (Git for Windows and the runners ship one), into a private temporary
## directory that is removed at exit: no key or certificate is ever committed. Dates in
## the past and future go through `openssl ca`, because `x509 -not_before` needs
## OpenSSL 3.4, and every subject comes from a config file, because an MSYS shell
## rewrites a `/CN=...` argument into a path.
import std/[atomics, exitprocs, nativesockets, net, os, osproc, streams, strutils,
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

  PeerCtx = object
    fd: SocketHandle
    domain: Domain
    kind: PeerKind
    cert, key: string
    accepts, served, abandoned, acceptError: ptr Atomic[int]
    stop: ptr Atomic[bool]

  TlsPeer* = ref object
    port*: int
    domain: Domain
    accepted, served, abandoned, acceptError: Atomic[int]
    stop: Atomic[bool]
    thread: Thread[PeerCtx]

when defined(windows):
  from std/winlean import accept
  var SO_RCVTIMEO {.importc, header: "winsock2.h".}: cint   # winlean lacks it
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

const clientPatienceMs = 10_000
  ## How long a peer waits for a client to say something or hang up. A test never keeps
  ## a connection that long, so a client that does has leaked it.

proc limitReads(client: Socket) =
  ## Bound every blocking read on `client`, those inside OpenSSL included.
  when defined(windows):
    setSockOptInt(client.getFd, SOL_SOCKET.int, SO_RCVTIMEO.int, clientPatienceMs)
  else:
    var limit = Timeval(tv_sec: posix.Time(clientPatienceMs div 1000))
    doAssert setsockopt(client.getFd, SOL_SOCKET, SO_RCVTIMEO, addr limit,
                        SockLen(sizeof(limit))) == 0

proc serveTls(ctx: SslContext, client: Socket): bool =
  ## Answer one client: handshake, then hold the connection until it hangs up. False
  ## when it never did. Any other failure is the client's verdict on the certificate,
  ## which the client side of the test asserts.
  var byte = '.'
  let start = getMonoTime()
  try:
    client.limitReads()
    ctx.wrapConnectedSocket(client, handshakeAsServer)
    discard client.send(addr byte, 1)
    while client.recv(addr byte, 1) > 0: discard
  except CatchableError:
    discard
  (getMonoTime() - start).inMilliseconds < clientPatienceMs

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

proc servePeer(ctx: PeerCtx) {.thread.} =
  {.cast(gcsafe).}:
    let server = newSocket(ctx.fd, ctx.domain, SOCK_STREAM, IPPROTO_TCP)
    var tls: SslContext
    if ctx.kind in {pkTls, pkTlsOnce}:
      tls = newContext(verifyMode = CVerifyNone, certFile = ctx.cert,
                       keyFile = ctx.key)
    var held: seq[Socket]
    while true:
      var client: Socket
      try: client = server.acceptFrom(ctx.domain)
      except OSError as e:
        ctx.acceptError[].store(e.errorCode.int)      # reported by `stop`
        break
      if ctx.stop[].load:                # the connection `stop` unblocks us with
        client.close()
        break
      let first = ctx.accepts[].fetchAdd(1) == 0
      case (if ctx.kind == pkTlsOnce: (if first: pkTls else: pkDrop) else: ctx.kind)
      of pkTls, pkTlsOnce:
        if not serveTls(tls, client): discard ctx.abandoned[].fetchAdd(1)
        # The close_notify can fail on a client that is already gone; the fd is closed
        # either way.
        try: client.close()
        except CatchableError: discard
        discard ctx.served[].fetchAdd(1)
      of pkDrop: client.close()
      of pkStall: held.add client
    for client in held: client.close()
    server.close()
    if not tls.isNil: tls.destroyContext()

proc loopback(domain: Domain): string =
  if domain == Domain.AF_INET6: "::1" else: "127.0.0.1"

proc listenOn(domain: Domain, port: int): Socket =
  result = newSocket(domain, SOCK_STREAM, IPPROTO_TCP)
  try:
    result.bindAddr(Port(port), loopback(domain))
    result.listen()
  except CatchableError:
    result.close()
    raise

proc start(listener: Socket, domain: Domain, port: int, kind: PeerKind,
           cert: string): TlsPeer =
  let pki = testPki()
  result = TlsPeer(port: port, domain: domain)
  createThread(result.thread, servePeer, PeerCtx(fd: listener.getFd, domain: domain,
    kind: kind, cert: (if cert.len > 0: pki.path(cert) else: ""),
    key: pki.dir / "leaf.key", accepts: addr result.accepted, served: addr result.served,
    abandoned: addr result.abandoned, acceptError: addr result.acceptError,
    stop: addr result.stop))

proc startPeer*(kind: PeerKind, cert = ""): TlsPeer =
  ## One peer on 127.0.0.1, on an ephemeral port.
  let listener = listenOn(Domain.AF_INET, 0)
  start(listener, Domain.AF_INET, listener.getLocalAddr()[1].int, kind, cert)

proc hasIpv6Loopback*(): bool =
  try:
    listenOn(Domain.AF_INET6, 0).close()
    true
  except CatchableError:
    false

proc startPeerPair*(v4, v6: PeerKind, certV4 = "", certV6 = ""): (TlsPeer, TlsPeer) =
  ## Two peers on the same port, one per loopback family: the two addresses a client
  ## dialling `localhost` falls back between.
  for attempt in 1 .. 20:
    let l4 = listenOn(Domain.AF_INET, 0)
    let port = l4.getLocalAddr()[1].int
    try:
      let l6 = listenOn(Domain.AF_INET6, port)
      return (start(l4, Domain.AF_INET, port, v4, certV4),
              start(l6, Domain.AF_INET6, port, v6, certV6))
    except CatchableError:
      l4.close()                         # taken on the other family: try another
  raiseAssert "no port was free on both loopback families"

proc startPeerBeside*(domain: Domain, cert: string): TlsPeer =
  ## A TLS peer on `domain`'s loopback with nothing listening on the other family.
  let listener = listenOn(domain, 0)
  start(listener, domain, listener.getLocalAddr()[1].int, pkTls, cert)

proc accepts*(peer: TlsPeer): int = peer.accepted.load

proc served*(peer: TlsPeer): int =
  ## Clients a `pkTls` peer is done with: each hung up, or refused the certificate.
  peer.served.load

proc stop*(peer: TlsPeer) =
  peer.stop.store(true)
  let poke = newSocket(peer.domain, SOCK_STREAM, IPPROTO_TCP)
  try: poke.connect(loopback(peer.domain), Port(peer.port))
  except CatchableError: discard
  poke.close()
  joinThread(peer.thread)
  let acceptError = peer.acceptError.load
  doAssert acceptError == 0, "the test server stopped accepting: " &
    osErrorMsg(OSErrorCode(acceptError))
  doAssert peer.abandoned.load == 0,
    "a client neither spoke nor hung up for " & $clientPatienceMs &
    " ms: its connection was leaked"

# --- an address whose connects never finish ------------------------------

type StalledAddress* = object
  held: seq[Socket]

proc stallAddress*(domain: Domain, port: int): StalledAddress =
  ## Make connects to `port` on `domain`'s loopback hang: nobody accepts, and the
  ## backlog is full, so Linux and macOS drop the next SYN. Windows answers it with a
  ## reset instead, so this does not work there.
  let listener = newSocket(domain, SOCK_STREAM, IPPROTO_TCP)
  result.held.add listener
  listener.bindAddr(Port(port), loopback(domain))
  listener.listen(1)
  for _ in 1 .. 16:
    let filler = newSocket(domain, SOCK_STREAM, IPPROTO_TCP)
    result.held.add filler
    try: filler.connect(loopback(domain), Port(port), timeout = 200)
    except TimeoutError: return
  raiseAssert "the backlog never filled up, so a connect would not stall"

proc release*(address: StalledAddress) =
  for socket in address.held: socket.close()
