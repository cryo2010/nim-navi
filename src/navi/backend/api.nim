## The transport contract every engine backend fulfils.
##
## A backend provides a `Conn` type and four operations, each blocking in the
## sync backend and returning a Future in the async backends:
##
##   connect(host, port, tls, cfg, proxy, alpn = @[],
##           connectMs = 0, readMs = 0, totalMs = 0) -> Conn
##   sendAll(conn, data)
##   recvSome(conn) -> string        ## "" signals the peer closed
##   close(conn)
##
## All three native backends declare `connect` with the same signature (including
## `totalMs`) so the shared engine can call it uniformly. `connectMs` bounds
## establishment; `readMs` is the per-read stall limit; `totalMs` is the overall
## per-attempt deadline (enforced inside `connect` on the sync backend, and by the
## async entry's `guard` on asyncdispatch/chronos, where the parameter is unused).
##
## The shared engine (`core/engine.nim`) drives these through `await`, which is
## the real await in async backends and an identity template in the sync one.
## TLS is negotiated inside `connect` based on the `tls` flag, so the engine
## stays transport- and scheme-agnostic.

from std/base64 import nil
from std/strutils import endsWith

const naviReadBufSize* = 65536
  ## Socket read chunk size in bytes. Draining the socket in 64 KiB reads instead of
  ## 4 KiB cuts read syscalls, per-read allocations, and framing/parse/decode passes
  ## ~16x on a fast stream -- the dominant throughput lever for downloads and SSE.

type
  TlsVersion* = enum
    ## A TLS protocol version for `TlsConfig.minVersion` / `maxVersion`.
    ## `tlsDefault` (the zero value) leaves that bound to the backend's default.
    tlsDefault, tls10, tls11, tls12, tls13

  CertVerifyProc* = proc(leafDer: string): bool {.closure, gcsafe, raises: [CatchableError].}
    ## User hook run after the built-in chain + hostname checks pass, receiving the
    ## peer's leaf certificate in DER form. Return false to reject the connection.
    ## An error in it, a `Defect` such as an index out of bounds included, rejects the
    ## connection as well.
    ## Use it for extra checks (custom pinning, CT, name policy). To replace
    ## verification entirely, set `insecureSkipVerify = true` and do all the
    ## checking here.

  TlsConfig* = object
    ## TLS options, including the client certificate for mTLS. Honored on all
    ## three native backends (sync, asyncdispatch, chronos), which run OpenSSL;
    ## `navi/js` does not present client certificates.
    ##
    ## The fields fall into four groups, laid out in order below: peer
    ## verification, the client credential (mTLS), session/context reuse, and
    ## protocol/cipher selection. (They are kept as flat fields rather than
    ## nested sub-objects so the `TlsConfig(caFile: "ca.pem")` construction
    ## idiom keeps working; the grouping is expressed by layout.)
    ##
    ## Every field's zero value is the safe one, so a bare `TlsConfig()` or
    ## `TlsConfig(caFile: "ca.pem")` still verifies the peer. `defaultTls()` adds
    ## the performance defaults on top (session resumption).

    # --- Peer verification -------------------------------------------------
    insecureSkipVerify*: bool ## skip the cert chain and hostname checks entirely.
                           ## Off by default (the zero value verifies), and meant
                           ## only for tests against a self-signed server. The
                           ## legacy `verify` accessor below is its inverse.
    caFile*: string        ## custom CA bundle path. "" uses the system trust store;
                           ## set, it REPLACES the system roots rather than adding to
                           ## them (curl's `--cacert` semantics), on every backend
                           ## including h3, so only chains anchored in this file
                           ## verify and public sites stop verifying. Use `caBundle`
                           ## to trust an extra CA *and* keep the system roots.
    caBundle*: string      ## additional trusted CA certificates as an in-memory PEM
                           ## string; added to the trust store alongside `caFile` /
                           ## the system roots (supplements, does not replace). This
                           ## is the additive option: with `caFile` empty, a
                           ## `caBundle` extends the system roots.
    pinnedKeys*: seq[string] ## SPKI SHA-256 pins (base64, HPKP form). When non-empty,
                           ## the peer's public key must match one pin or the
                           ## connection is rejected -- checked after chain + hostname
    verifyCallback*: CertVerifyProc ## optional post-verification hook (see CertVerifyProc)

    # --- Client credential for mTLS ----------------------------------------
    # The credential can come from several sources; precedence is `pkcs12File`,
    # then in-memory (`certPem`/`keyPem`), then the `certFile`/`keyFile` pair.
    # Files may be PEM or DER, detected by content rather than extension: PEM when
    # a `-----BEGIN` boundary starts one of the file's lines (RFC 7468 allows
    # explanatory text before it), DER otherwise. An encrypted key is decrypted
    # with `password` in either encoding, PEM or PKCS#8 DER.
    #
    # `certPem`, `keyPem` and `password` hold secret material in ordinary Nim
    # strings, and a client keeps its copy of them for its whole lifetime because
    # the SSL_CTXs are built lazily, on the first connect of each ALPN shape. A
    # long-running process therefore exposes the passphrase and the PEM key to a
    # heap dump or a core file even after OpenSSL holds the decrypted key. Once a
    # client has been built, `client.clearTlsSecrets()` builds the remaining
    # contexts eagerly and then zeroes navi's copy; `cfg.tls.clearTlsSecrets()`
    # does the same for a `TlsConfig` you still hold yourself (navi cannot reach
    # it, since the config was copied by value). See `clearTlsSecrets` below.
    pkcs12File*: string    ## a PKCS#12/PFX bundle (cert + key + chain); highest precedence
    certPem*: string       ## client certificate as an in-memory PEM string (may hold a chain).
                           ## Secret when it also carries the key (`keyPem` = "")
    keyPem*: string        ## private key as an in-memory PEM string ("" reuses `certPem`).
                           ## SECRET; see the note above and `clearTlsSecrets`
    certFile*: string      ## client certificate file (PEM or DER) for mTLS
    keyFile*: string       ## private key file for `certFile`; "" reuses certFile
    password*: string      ## passphrase for an encrypted key (PEM or an encrypted
                           ## PKCS#8 DER key), or the PKCS#12 bundle password.
                           ## SECRET; see the note above and `clearTlsSecrets`

    # --- Session + context reuse (performance) -----------------------------
    resumeSessions*: bool  ## reuse TLS sessions across connections to the same origin
                           ## (abbreviated handshake); on by default via `defaultTls()`
    sessionCache*: RootRef ## per-client session store, set by `newNavi`; the TLS
                           ## backend owns the concrete type. Not user-configurable.
    contextStore*: RootRef ## per-client shared TLS-context store, set by `newNavi`;
                           ## lets every connection reuse one SSL_CTX instead of
                           ## rebuilding it. Backend-owned type; not user-configurable.

    # --- Protocol version + cipher selection -------------------------------
    minVersion*: TlsVersion ## lowest TLS version to negotiate (`tlsDefault` = unset)
    maxVersion*: TlsVersion ## highest TLS version to negotiate (`tlsDefault` = unset)
    ciphers*: string       ## TLS <=1.2 cipher list, OpenSSL format (colon-separated,
                           ## e.g. "ECDHE-RSA-AES128-GCM-SHA256"); "" = library default
    cipherSuites*: string  ## TLS 1.3 ciphersuites (colon-separated, e.g.
                           ## "TLS_AES_128_GCM_SHA256"); "" = library default

  ProxyKind* = enum
    pkHttp     ## an HTTP proxy: CONNECT tunnel for https, absolute-URI for http.
               ## `ProxyTarget.tls` says whether the proxy itself is spoken to over TLS
    pkSocks5   ## a SOCKS5 proxy: a raw TCP tunnel for both http and https targets
    pkUnix     ## not a proxy: dial this Unix socket path directly (`host` holds the
               ## path). The request still uses origin form and the URL host for
               ## Host + TLS SNI; proxies are bypassed.

  ProxyTarget* = object
    ## The proxy to dial through. An empty `host` means a direct connection. An
    ## HTTP proxy issues a CONNECT tunnel for https targets; a SOCKS5 proxy tunnels
    ## every target. `user`/`pass` authenticate to the proxy (Proxy-Authorization
    ## for an HTTP proxy, RFC 1929 for SOCKS5) and are already percent-decoded.
    kind*: ProxyKind
    tls*: bool             ## an `https://` proxy: TLS to the proxy, verified against
                           ## `host`, before anything else is written (#483). Only
                           ## ever set together with `pkHttp`.
    alwaysTunnel*: bool    ## CONNECT for a plain-http target too. Set by the WebSocket
                           ## openers: an Upgrade is hop-by-hop, so RFC 6455 4.1 has
                           ## `ws://` go through a tunnel like `wss://`.
    host*: string
    port*: int
    user*: string
    pass*: string
    id*: string            ## what makes a connection through this proxy different from
                           ## one through another (scheme, host, port, credentials);
                           ## part of the pool key. Holds a hash, never the password.

  NoProxyKind* = enum nkNone, nkAll, nkName, nkNet
  NoProxyEntry* = object
    ## One target that NO_PROXY keeps away from the proxy (see core/proxy.nim).
    kind*: NoProxyKind
    name*: string            ## `nkName`: the name, which covers its subdomains
    ip*: array[16, uint8]    ## `nkNet`: the address, IPv4 in its IPv4-mapped form,
    bits*: int               ## and how many of its leading bits have to match
    port*: int               ## 0 for any

  ResolvedProxy* = ref object
    ## The proxy configuration, resolved at client construction and again when
    ## `config.proxy` or `config.unixSocket` has changed (see core/proxy.nim), so
    ## per-request resolution is a cheap NO_PROXY host match rather than repeated env
    ## reads and URL parsing. `proxy` and `unixSocket` are what it was made from.
    ## `unix` (when
    ## its kind is `pkUnix`) short-circuits everything: a Unix socket bypasses
    ## proxies. Otherwise `httpTarget`/`httpsTarget` are the pre-parsed dial
    ## targets the request scheme selects between (identical when `proxy` is set,
    ## since an explicit proxy applies to both), and `noProxy` is the prepared
    ## exclusion list.
    proxy*, unixSocket*: string
    unix*: ProxyTarget
    httpTarget*: ProxyTarget
    httpsTarget*: ProxyTarget
    noProxy*: seq[NoProxyEntry]

proc wantsVerify*(tls: TlsConfig): bool = not tls.insecureSkipVerify
  ## Whether to verify the cert chain and hostname. On unless
  ## `insecureSkipVerify` was set, so every way of building a `TlsConfig`
  ## (including a bare one) authenticates the peer.

proc verify*(tls: TlsConfig): bool = not tls.insecureSkipVerify
  ## Compatibility accessor for the old `verify` field, which was replaced by
  ## `insecureSkipVerify` so the zero value would be the secure one. Prefer
  ## `insecureSkipVerify` (or `wantsVerify` to read it) in new code.

proc `verify=`*(tls: var TlsConfig, v: bool) =
  ## Compatibility setter for the old `verify` field: `tls.verify = false` is
  ## the same as `tls.insecureSkipVerify = true`.
  tls.insecureSkipVerify = not v

proc accepts*(verify: CertVerifyProc, leafDer: string): bool
    {.raises: [CatchableError].} =
  ## The verdict of the user's hook. It reads what a server sent, so a bug in it can be
  ## the server's to trigger. A `Defect` would pass all the cleanup of a failed connect on
  ## its way out, and be taken for nobody's failure in a connect that requests share
  ## (#506), so it becomes a `ValueError`, like any other rejection.
  try: verify(leafDer)
  except Defect as e:
    raise newException(ValueError, "navi: the verify callback failed: " & e.msg)

proc refuseNul*(cfg: TlsConfig) {.raises: [ValueError].} =
  ## Raise for a field that OpenSSL would only read up to a NUL: another file, a shorter
  ## password or fewer ciphers than was asked for.
  template check(field: untyped) =
    if '\0' in cfg.field:
      raise newException(ValueError, "navi: NUL in TlsConfig." & astToStr(field))
  check caFile
  check caBundle          # (this one and the PEMs: only the h3 driver)
  check pkcs12File
  check certPem
  check keyPem
  check certFile
  check keyFile
  check password
  check ciphers
  check cipherSuites

proc tlsName*(host: string): string =
  ## The name of `host` in TLS. A trailing dot makes a DNS name absolute and is not part
  ## of it: SNI has none (RFC 6066 3), and neither has a name in a certificate, so with
  ## the dot nothing would match. `Host` keeps it, as in curl and the browsers.
  if host.endsWith('.'): host[0 .. ^2] else: host

proc requireVerifiableHost*(host: string, verify: bool) =
  ## Fail closed when peer verification is on but there is no identity to check
  ## the certificate against. An empty `host` used to mean "chain-only": no SNI
  ## was sent, `SSL_set1_host` was never called and the post-handshake
  ## `X509_check_host` / `X509_check_ip_asc` step was skipped, so ANY certificate
  ## chaining to a trusted CA was accepted for the connection (#435). "Verify on"
  ## must never quietly become "verify the chain but not who is on the other end",
  ## so the handshake is refused instead.
  ##
  ## Reachable only through a URL the application built with no authority
  ## (`https:///path`) over a `unixSocket`, or on a platform whose
  ## `getaddrinfo("")` resolves to loopback; `buildRequest` and the WebSocket
  ## openers now reject such a URL up front, and this is the transport-level
  ## backstop for anything that reaches TLS another way (a middleware that
  ## rewrites `ctx.req.url`, a backend used directly). `insecureSkipVerify` is
  ## still an explicit opt-out: with verification off there is nothing to check
  ## and an empty host stays legal, which is what the Unix-socket and
  ## raw-fd test paths use.
  ##
  ## Pure logic, deliberately placed here rather than in `openssl_ctx` so it is
  ## unit-testable without loading libssl.
  if verify and host.tlsName.len == 0:
    raise newException(ValueError,
      "navi: no hostname to verify against (the URL has an empty host); " &
      "give the URL a host, or set tls.insecureSkipVerify to connect without " &
      "an identity check")

proc h3TlsUsable*(tls: TlsConfig): bool =
  ## Whether an HTTP/3 leg can be taken at all under this TLS policy. QUIC always
  ## uses TLS 1.3 (RFC 9001 4.2), so a `maxVersion` below it can never be met on
  ## h3. The dispatcher then skips the advertised h3 endpoint and stays on h2/h1
  ## rather than failing a request over a bound the TCP legs satisfy fine.
  tls.maxVersion == tlsDefault or tls.maxVersion >= tls13

proc wantsResume*(tls: TlsConfig): bool = tls.resumeSessions
  ## Whether to reuse TLS sessions across connections to the same origin (a
  ## resumed handshake skips the certificate exchange and the server's signature).
  ## `defaultTls()` / `initNaviConfig()` turn it on.

proc clientKeyFile*(tls: TlsConfig): string =
  ## Path to the client private key: `keyFile` when set, otherwise `certFile`
  ## (a single PEM commonly holds both the certificate and its key).
  if tls.keyFile.len > 0: tls.keyFile else: tls.certFile

proc cleanse*(s: var string) {.raises: [].} =
  ## Overwrite `s`'s bytes with zeroes and then empty it, so the secret is gone
  ## from the heap before the payload is freed or reused (issue #438). Use it on
  ## key material -- a passphrase, a PEM/DER private key, a PKCS#12 bundle -- that
  ## your own code is finished with.
  ##
  ## `setLen 0` alone only moves the length: the bytes stay in the allocator's
  ## free list until something else happens to overwrite them, which is exactly
  ## what a heap dump or a core file picks up.
  ##
  ## It cannot wipe a string that is backed by a LITERAL, a `const`, or
  ## `staticRead`: that payload lives in the binary's read-only data and is shared
  ## by every copy, so under `--mm:arc`/`--mm:orc` the write goes to a private
  ## copy (`prepareMutation`) and the original stays readable for the life of the
  ## process, while under `--mm:refc` it would fault. `cleanse` empties the string
  ## either way and never faults, but the secret is still in the image: read
  ## secrets at RUN TIME (a file, an environment variable, a secrets API) rather
  ## than compiling them in. Nothing can undo a compiled-in secret, which is why
  ## this is a documented limitation and not a check.
  ##
  ## On the JavaScript backend it can only empty the string: a JS string is an
  ## engine-managed value with no buffer navi can reach, and nothing here could
  ## affect the copies the engine keeps. `navi/js` presents no client certificate,
  ## so no key material reaches it through navi in the first place.
  when not defined(js):
    if s.len > 0:
      prepareMutation(s)   # a literal-backed string shares an immutable payload
      # The pointer is `volatile`, which is what makes the stores through it
      # survive: zeroing a buffer that is about to be freed or shortened is a dead
      # store, and an optimising build is entitled to drop it (that is exactly what
      # happened to the earlier version of this loop, whose accumulator the compiler
      # folded to a constant, leaving nothing behind but a store of 0 to a global).
      # A volatile pointer must be re-read from memory on every iteration, so the
      # compiler cannot know which object is being written and cannot prove the
      # write dead. This is the trick `OPENSSL_cleanse` plays, done in Nim so it
      # also works in a build without `-d:ssl` (`api` stays OpenSSL-free).
      var p {.volatile.} = cast[ptr UncheckedArray[byte]](addr s[0])
      for i in 0 ..< s.len:
        p[i] = 0
  s.setLen(0)

proc clearTlsSecrets*(tls: var TlsConfig) {.raises: [].} =
  ## `cleanse` the in-memory secret material this config carries -- `password`,
  ## `keyPem` and `certPem` -- leaving every other field untouched. `certPem` goes
  ## too because a single PEM commonly holds the certificate and its key, and the
  ## certificate alone is public anyway.
  ##
  ## This is the raw wipe, for a `TlsConfig` YOU still hold: `newNavi` copies the
  ## config by value, so navi can never reach your copy. For navi's own copy call
  ## `client.clearTlsSecrets()` instead -- it builds the remaining TLS contexts
  ## first, so the client keeps working afterwards. Calling this on a config a
  ## client was built from is safe and does not affect that client.
  ##
  ## After it, this config can no longer build a TLS context that needs the
  ## in-memory credential; `certFile`/`keyFile`/`pkcs12File` still work unless the
  ## key on disk is passphrase-protected.
  cleanse(tls.password)
  cleanse(tls.keyPem)
  cleanse(tls.certPem)

proc defaultTls*(): TlsConfig =
  TlsConfig(resumeSessions: true)  # verification is on by default; add resumption

proc direct*(): ProxyTarget = ProxyTarget()
proc isSet*(p: ProxyTarget): bool = p.host.len > 0

proc usesAbsoluteForm*(p: ProxyTarget, isTls: bool): bool =
  ## Whether a request should use absolute-URI form on its request line: only for a
  ## plain-http target through an HTTP proxy. A SOCKS5 proxy tunnels raw TCP, so the
  ## request uses origin form as if talking to the server directly.
  p.isSet and p.kind == pkHttp and not isTls and not p.alwaysTunnel

proc absoluteFormAuth*(p: ProxyTarget, isTls: bool): string =
  ## The `Proxy-Authorization` value for the requests that `p` reads itself, "" if there
  ## is none. It stays with the connection to the proxy (`Conn.proxyAuth`), which adds it
  ## to the bytes it writes. A `Request` is what a middleware sees and may log, so it
  ## never holds the credentials.
  if p.usesAbsoluteForm(isTls) and (p.user.len > 0 or p.pass.len > 0):
    result = "Basic " & base64.encode(p.user & ":" & p.pass)

proc usesConnect*(p: ProxyTarget, isTls: bool): bool =
  ## Whether the target is reached through a CONNECT tunnel: every https target of an
  ## HTTP proxy, and every target when the caller needs an end-to-end connection.
  p.isSet and p.kind == pkHttp and (isTls or p.alwaysTunnel)

proc proxyTlsConfig*(cfg: TlsConfig): TlsConfig =
  ## The TLS policy for the hop to an `https://` proxy. A client has one `TlsConfig`,
  ## written with the target in mind, so what crosses over is chosen field by field
  ## (a new field stays out until somebody decides otherwise):
  ##
  ## * trust anchors, version bounds, ciphers and session resumption apply;
  ## * `pinnedKeys` and `verifyCallback` do not: they describe the target, and are
  ##   still enforced on it inside the tunnel;
  ## * the client certificate does not: presenting it would tell the proxy who the
  ##   user is to the target;
  ## * `insecureSkipVerify` does not: skipping the checks for a test server must not
  ##   hand the proxy password to whoever answers on the proxy's address. A proxy with
  ##   a private certificate needs its CA in `caFile` or `caBundle`.
  TlsConfig(caFile: cfg.caFile, caBundle: cfg.caBundle,
            resumeSessions: cfg.resumeSessions, sessionCache: cfg.sessionCache,
            contextStore: cfg.contextStore,
            minVersion: cfg.minVersion, maxVersion: cfg.maxVersion,
            ciphers: cfg.ciphers, cipherSuites: cfg.cipherSuites)
