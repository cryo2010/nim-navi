# Threat Model

navi is an HTTP **client**, so it sits on the untrusted-input boundary from the
client side: it decides *who to trust* (TLS), and then it parses
server-controlled bytes on every response, including status lines, headers,
HPACK, HTTP/2 frames, and compressed bodies. A malicious or compromised server,
or an attacker on the path, is the threat. This document describes what navi
defends against, organized under the [STRIDE](https://en.wikipedia.org/wiki/STRIDE_model)
framework, and how each defense is verified.

The guiding principle is **verify, and never over-trust the peer**: certificate
and hostname verification are on by default, credentials never follow a request
across an origin boundary, and everything a hostile server can make the client do
(allocate memory, wait, retry) is bounded.

To go beyond the defaults, see [HARDENING.md](HARDENING.md). To report a
vulnerability, see [SECURITY.md](SECURITY.md).

## Scope and trust boundaries

- **Trusted:** the calling application and the code it runs. navi's middleware
  runs with the application's privileges.
- **Untrusted:** the network path, the server, and any proxy. Every byte navi
  receives (status, headers, redirects, `Set-Cookie`, framing, compressed
  payloads) is treated as adversarial input.
- **Attacker positions considered:** a hostile or compromised origin server, a
  machine-in-the-middle on the network, and a malicious proxy.

navi is a library, not a sandbox: the application chooses which URLs to fetch and
supplies the credentials. Decisions that depend on deployment policy (which hosts
are safe to reach, how secrets are stored) are the application's, and are listed
under [Application responsibilities](#application-responsibilities).

## Secure-by-default posture

Defaults are secure. The security-relevant behaviors that are **on by default**:

| On by default | Mechanism |
|---------------|-----------|
| Certificate chain + hostname verification | `tls.verify = true` (`defaultTls()`) |
| TLS session resumption, scoped per origin | `tls.resumeSessions = true` |
| Cross-origin `Authorization` stripping on redirect | `core/redirect.nim` |
| Cookie re-scoping by domain/path (RFC 6265) | `core/cookies.nim` |
| Redirect cap (20) | `maxRedirects = 20` |
| Idempotent-only retries | `defaultRetryPolicy()` |
| `Retry-After` clamped to `retry.maxDelay` (10 s) | `core/retry.nim` |
| HPACK / CONTINUATION / framing bounds | `proto/h2/*` |
| HTTP/2 server push disabled | `proto/h2/conn.nim` |
| Raise on non-2xx | `throwHttpErrors = true` |

Security controls that are **opt-in** (off until you set them):

| Opt-in | Field / flag |
|--------|--------------|
| Response body cap (decompression-bomb guard) | `maxResponseBytes` (default `0`, unbounded) |
| WebSocket message cap | `websocket(..., maxMessageBytes)` (default `0`: 64 MiB for a frame, unbounded for a message) |
| Per-phase timeouts | `timeouts.connect` / `.read` / `.total` (default `0`) |
| TLS version floor/ceiling | `tls.minVersion` / `tls.maxVersion` |
| TLS cipher restriction | `tls.ciphers` / `tls.cipherSuites` |
| Custom CA / private trust anchor | `tls.caFile` |
| Client certificate (mTLS) | `tls.certFile` / `pkcs12File` / `certPem` |
| HTTP/3 | build with `-d:naviHttp3` (its default `http` set then includes `H3`; drop `H3` from `http` to opt a client out) |

[HARDENING.md](HARDENING.md) shows how to set the opt-in controls.

## STRIDE analysis

### Spoofing (is the peer who it claims to be?)

**Threat:** a machine-in-the-middle or an imposter server presents a forged or
mismatched certificate.

**Mitigation:** on the native OpenSSL backends (sync, asyncdispatch, chronos) navi builds
the `SSL_CTX` through std/net's `newContext`, then seeds `CVerifyPeer`
(`SSL_VERIFY_PEER`) from `tls.verify`, so the handshake aborts on an untrusted
chain. The expected identity is bound into the SSL before the handshake
(`SSL_set1_host` for DNS names, `X509_VERIFY_PARAM_set1_ip_asc` for IP literals), so
a name mismatch aborts the handshake before a client certificate is sent; navi then
confirms `SSL_get_verify_result == X509_V_OK` and repeats the identity match
(`X509_check_host`, or `X509_check_ip_asc` for IP literals). Partial wildcards are
rejected and a certificate that carries dNSName SANs is matched on those alone, the
subject CN being consulted only for a SAN-less certificate (RFC 9525). See `src/navi/backend/openssl_ctx.nim`
and `defaultTls()` in `src/navi/backend/api.nim`. A refused certificate is
reported with its X509 reason and code, and that error is kept when a later address of
the same host fails to connect, so an interception attempt does not read as an outage (a
connect timeout still takes precedence). A private CA is trusted via `tls.caFile`;
treat it as fixed at `newNavi`, since withdrawing trust takes a new client. The
`SSL_CERT_FILE`/`SSL_CERT_DIR` variables replace the default roots on the h3 leg only.
Mutual authentication uses a client certificate
(`certFile`/`pkcs12File`/`certPem`). HTTP/3 applies the same `TlsConfig` to the
QUIC handshake in the shared C driver (`src/navi/backend/h3client.cpp`, driven by
`quic.nim`/`quic_async.nim`/`quic_chronos.nim`): trust store, `caBundle`, client
credential and cipher selection are configured on the QUIC `SSL_CTX`, the chain and
hostname are checked before the h3 session is bound, and the pins/verify callback run
from Nim on the exported leaf before the connection carries a request or is pooled
(#419). Those checks run after the server's handshake flight and before the client's is
sent, so a refused server gets neither a request nor the client certificate, only a
`CONNECTION_CLOSE` with a TLS alert (and never anything beyond the alert code). There is
no session resumption or 0-RTT on this leg. Each address of a host is verified on its own
connection; if all of them fail, a certificate rejection is the error reported, here even
when the connect budget runs out, because a dead address looks like silence to QUIC. An
h3 failure still falls back to h2/h1, which verifies the server itself, except for a
refused pin or callback, which is an error for that request. After either, requests avoid
the h3 endpoint for a while and use h2/h1, where the same checks apply. An origin that
names a host with many addresses gets connection attempts to 16 of them at most, and
forged ICMP errors are ignored once the server has sent an authentic packet. Turning verification off is a deliberate, explicit `tls.insecureSkipVerify = true`.

The pins and the callback run inside the handshake on every leg, after the standard checks and
before the client's certificate goes out, so a server that they refuse does not learn who the
client is (#637). A resumed TLS session carries neither side's certificate; there they check
the remembered one, right after the handshake. A damaged certificate among good ones, and a NUL
in a file name, password or cipher list, are errors, not something to skip (#638, #639).

An `https://` proxy gets the same verification, against the proxy's own name, before
navi sends it a `CONNECT`, credentials or a request, and `insecureSkipVerify` does not
switch that off. The target is then verified separately inside the tunnel, pins and
callback included, so the proxy cannot stand in for it (#483).

**Verified by:** `https_proxy.sh` on Linux for both hops of an `https://` proxy;
`tls_conformance.sh` on Linux, Windows and macOS (expired, not yet
valid, wrong DNS name, wrong IPv4 or IPv6 address, self-signed, untrusted root, missing
or expired intermediate, non-CA issuer, client-only EKU, altered signature and MD5
signature, each refused by every native client on a direct connection with the expected
X509 error and before any application data is sent; for a wrong DNS name and an expired
certificate also through a CONNECT and a SOCKS5 proxy, over `wss`, after a redirect,
without timeouts, and over a Unix socket except on Windows), including acceptance through
the default trust store on all three; the same suite's `resumed` cases, where only the
check after the handshake (`verifyPeer`) can refuse, on each of those paths;
`tls_sabotage.sh`, nightly, which removes parts of the verification, each of the two
layers alone included, and requires that suite to fail; `tests/interop/http3/verify.sh` for the QUIC path;
`ca_verify.sh` with `host_verify.nim` and `host_wildcard.nim` (SAN, CN and wildcard
rules); `tls_pin.sh` (SPKI pins and the verify callback), `test_tls_reject*.nim` (that a refused server
does not get the client certificate); `mtls.sh`
(client-certificate handshake). TESTING.md lists what these cannot catch.

On a Mac without OpenSSL 3, navi falls back to Apple's LibreSSL. The copy `std/openssl`
loads there can neither be told the expected name nor refuse weak signatures, so on any
LibreSSL, and any other library without those functions, navi runs that part of the
verification itself, inside the handshake: the name or address, and OpenSSL's security
level 2 for the chain (no MD5 or SHA-1 signature, no RSA key under 2048 or elliptic
curve under 224 bits). A wrong server is therefore refused before a client certificate
is shown to it. The configured roots are tried before the certificates the server sent, as
OpenSSL does, so an old root that also signed a new one counts only for a client that does
not trust the new one. `tls_conformance.sh` runs its whole list on that library on macOS. If
the library lacks even what this check needs, building the TLS context fails.

**Residual risk:** that LibreSSL is old (2.5.5) and unmaintained, and speaks at most TLS
1.2. Prefer OpenSSL 3 (see README). SPKI/public-key pinning (`tls.pinnedKeys`) and a custom verify
callback (`tls.verifyCallback`) are available but off by default; revocation is
left to OpenSSL's defaults (no added OCSP/CRL). See
[Application responsibilities](#application-responsibilities).

### Tampering (was the response altered in transit?)

**Threat:** an on-path attacker modifies response bytes, or a hostile server
sends malformed framing to corrupt navi's state.

**Mitigation:** TLS provides integrity for the transported bytes once the peer is
authenticated (Spoofing, above). Above the transport, navi's sans-io parsers
treat the response as adversarial and reject malformed input rather than
misbehaving: the HTTP/1.1 parser rejects a negative `Content-Length` and bounds
the chunk size (`src/navi/proto/h1.nim`), and the HTTP/2 layer rejects frame-size
violations, padding that meets or exceeds the payload, and other protocol errors
with a connection error (`src/navi/proto/h2/conn.nim`, `frame.nim`).

**Verified by:** `test_h2_conn.nim`, `test_h2_frame.nim`, and the `h1`,
`frame`, `hpack`, `huffman`, `h2conn`, `h2raw`, `h2mux`, `ws`, `sse`, `decode` and `client` fuzz targets.

### Repudiation

**Threat / mitigation:** repudiation is minimal for an HTTP client, which does not
maintain an authoritative audit log. Request/response logging and auditing are the
application's concern; navi's middleware hook is the place to add them.

### Information Disclosure (does a secret leak to the wrong party?)

**Threat:** a redirect or a mis-scoped cookie hands a credential to a host that
should not receive it.

**Mitigation:**

- **Credentials on redirect.** Following a redirect must not hand a secret to a
  host that did not have it. `redirectRequest` (`src/navi/core/redirect.nim`)
  rebuilds the follow-up request and strips `Authorization` when the target's
  origin differs from the current one, drops the `Cookie` header unconditionally
  and recomputes it from the jar for the new target (so cookies are re-scoped, not
  replayed verbatim), and degrades a non-idempotent method to `GET` (dropping the
  body) on 301/302/303, matching browser/fetch behavior; 307/308 preserve method
  and body. A caller's `Host` is dropped when the host or port changes. **Every other
  header follows, a custom credential such as `X-Api-Key` included**: navi cannot tell
  which header is a secret, and curl does the same.
- **Proxy credentials.** `Proxy-Authorization` is written only into a `CONNECT` or
  into an absolute-form request that the proxy itself reads. The route is decided
  again for each redirect and retry, and a caller-set field is dropped wherever the
  origin would be the reader: direct, inside a tunnel, over h2 or h3, and in a
  WebSocket handshake. No error message quotes a proxy URL. To an `http://` proxy
  the credentials travel in cleartext; an `https://` one protects them.
- **Going around the proxy.** An unusable proxy setting raises when the client is
  built instead of meaning "no proxy", HTTP/3 is off for proxied targets, and
  `navi/js`, which cannot honor `proxy`, refuses it.
- **Cookie scoping.** The jar enforces RFC 6265 domain and path matching
  (`src/navi/core/cookies.nim`): a host-only cookie is not sent to a subdomain, a
  `Domain` cookie is, a `Set-Cookie` for an unrelated domain, for a top-level
  domain or for part of an IP address is rejected, path
  matching respects `/` boundaries, and the `Secure` attribute is honored (a
  Secure cookie is never sent over plaintext, and a response that came over
  plaintext cannot set, replace, delete or shadow one).
- **Session-cache scoping.** TLS session resumption is scoped per origin
  (`host:port`), so a cached session is only ever presented back to the server it
  came from. Sessions with an `https://` proxy are kept under keys of their own.

**Verified by:** `test_cookies.nim` (RFC 6265 scoping), redirect coverage in
`test_entries.nim`, `test_proxy.nim` and `https_proxy.sh` (proxy credentials and
routing), `tests/interop/http3/proxy_test.nim`.

**Residual risk:** a secret placed directly in a URL (query string) is the
application's to manage; navi re-scopes headers and cookies, not URL contents.
So is one in a header of its own (`X-Api-Key`), which a cross-origin redirect carries
to the new host: set `maxRedirects = 0` where the server is not trusted with that.
There is no public suffix list: a server under `co.uk` can set a cookie that is sent
to every other host under `co.uk`.

### Denial of Service (can a hostile server exhaust the client?)

**Threat:** a malicious server tries to make navi allocate unbounded memory, wait
indefinitely, or spin.

**Mitigation:** everything server-controlled is bounded.

- **Decompression bombs.** `maxResponseBytes` bounds the body; on the native
  backends the cap wraps the decoding sink, so it counts *decompressed* bytes and
  the overflowing chunk is never delivered (`src/navi/core/decompress.nim`,
  `response.nim`). For HTTP/2 the stream is RST. This is **opt-in** (default `0`,
  unbounded), so set it for untrusted servers.
- **HPACK bomb.** The decoder adds up the decoded field-list size and drops the list
  *during* decode once it passes its cap, rather than expanding first. That costs the
  stream (`HeaderTooLargeError`); the rest of the block is only followed for the dynamic
  table, up to 4 MiB of copies, or the connection ends. So it does for a dynamic-table
  size update above the advertised maximum
  (`src/navi/proto/h2/hpack.nim`).
- **CONTINUATION flood.** A peer streaming endless CONTINUATION frames to grow one
  header list is cut off with the connection once the frames of one section come to 1 MiB,
  empty ones included. A section over 128 KiB that does end costs only its stream
  (`src/navi/proto/h2/conn.nim`).
- **TLS records without data.** HelloRequests, session tickets and KeyUpdates give the caller
  nothing, and OpenSSL processes as many as there are in one call. After 256 reads from the
  connection navi makes it stop, looks at the timeouts and lets the event loop have a turn. That
  goes for the handshake too, where anyone on the path can send them (#632)
  (`src/navi/backend/openssl_ctx.nim`, `limitReads`).
- **Endless HTTP/3 header sections and datagrams.** Each header or trailer section of an h3
  response is capped at 128 KiB, those of interim (1xx) responses are dropped, and at most
  256 datagrams are read before the timeouts are looked at again
  (`src/navi/backend/h3client.cpp`).
- **Oversized chunks / framing.** The HTTP/1.1 chunk size is bounded and HTTP/2
  frame/padding violations raise, as under Tampering.
- **WebSocket frames / messages.** A single WebSocket frame is capped at 64 MiB, or at a
  larger `maxMessageBytes` (`ws.stream()` never holds more than 64 KiB of one), and a
  reserved opcode or an out-of-range 64-bit length fails the
  connection (`src/navi/proto/ws.nim`). A *reassembled* message (across continuation
  frames) is bounded by the **opt-in** `websocket(..., maxMessageBytes)`; once a frame's
  header takes the message past it navi closes with 1009 and raises `WsMessageTooLarge`,
  so a peer cannot grow one message without bound. Memory is taken as the payload arrives,
  not on the word of the header.
- **Cached responses.** The store of `mw.cache` is bounded in bytes and entries (64 MiB and
  10,000 by default) whatever `max-age` says, and evicts the least recently used
  (`src/navi/private/mw/httpcache.nim`).
- **Cookie flood.** The jar holds at most 180 cookies per domain and 3000 in total, of
  4096 bytes each, storing them takes about linear time, and a `Cookie` line has at most
  8190 bytes (`src/navi/core/cookies.nim`). A full jar takes from the site with the most
  cookies first, so one site cannot push out another's. What remains, without a public
  suffix list: an attacker with thousands of domains, or with many under one suffix of
  two labels or more (`a.co.uk`, `b.co.uk`, ..., or any under `k12.ma.us`), can still do
  it, and cookies set over plain http can be pushed out by any host of the same site.
- **`Retry-After` tarpit.** A `Retry-After` value is honored but clamped to
  `retry.maxDelay` (10 s default), so a server cannot park the client for hours
  (`src/navi/core/retry.nim`).
- **A redirect without an end.** The body of a response that another request follows (a
  redirect, a digest challenge, a status that is retried) is read for 250 ms and 32 KiB at
  most, then its connection or stream is dropped (`src/navi/core/sinkgate.nim`).
- **Stalls.** Per-phase `connect` / `read` / `total` timeouts bound
  establishment, a stall in either direction (no response bytes, or a peer that stops
  taking what is sent), and the whole request. These are
  **opt-in**; `total` is enforced on all four backends, `connect`/`read` on the
  native ones.
- **Silent name servers.** `getaddrinfo` cannot be interrupted, so it runs on threads that a
  request can walk away from (`src/navi/backend/resolver.nim`). Lookups that were given up do
  not count against the 64 that may run at a time, but there are at most 512 threads per
  process, and three lookups per name. Whoever makes navi look up 512 silent names within
  half a minute can still hold up other lookups. With `--threads:off` each one blocks.
- **HTTP/2 flow control and push.** navi advertises a bounded flow-control window
  and keeps server push disabled (`src/navi/proto/h2/conn.nim`), so a server
  cannot push unsolicited responses at the client.

**Verified by:** `test_h2_hpack.nim` (decoded-list bomb), `test_h2_conn.nim` (DoS
limits, flow control, padding), `test_entries.nim` and `test_stream_decompress.nim`
(`maxResponseBytes`), `tests/interop/http3/hostile_test.nim` (HTTP/3), `test_ws.nim` (frame/message caps, reserved opcode, oversized
length), `dns_spec.nim` (silent name servers), `test_cookies.nim` (limits of the jar),
`test_httpdate.nim` (mutated headers), `retry.nim` coverage in `test_async.nim`.

### Elevation of Privilege

**Threat / mitigation:** largely not applicable to a client library. navi does
not cross a privilege boundary; its middleware runs with the calling
application's privileges and adds none. The closest real risk is a request being
steered at an internal resource (SSRF), which is a deployment-policy decision left
to the application (see below).

## Application responsibilities

Some client-side risks depend on how navi is used and belong to the calling
application, not the library:

- **SSRF.** navi connects to whatever URL it is given and follows redirects to
  wherever they point. If URLs (or redirect targets) can be attacker-influenced,
  the application must validate the destination (deny internal ranges, cloud
  metadata IPs, and so on); navi does not, because "which hosts are safe to reach"
  is deployment policy. `maxRedirects = 0` lets you inspect a 3xx before following
  it yourself.
- **Certificate pinning.** navi supports a custom CA (`tls.caFile` or the
  in-memory `tls.caBundle`), version and cipher pinning, SPKI/public-key pinning
  (`tls.pinnedKeys`), and a custom verify callback (`tls.verifyCallback`). Pin the
  trust anchor via `caFile`/`caBundle`, or pin the exact key via `pinnedKeys`, to
  constrain the accepted chain.
- **Secret handling.** `Authorization` set via `config.auth` or a header is
  stripped across origins on redirects, but secrets placed directly in a URL
  (query string) or in a custom header (`X-Api-Key`) are the application's to manage.

## Known limitations

These are documented boundaries, not open holes:

- **Response body is unbounded by default.** `maxResponseBytes` defaults to `0`;
  set it when consuming untrusted servers. Header/HPACK/CONTINUATION growth is
  bounded regardless of this setting.
- **Revocation** is left to OpenSSL's defaults; navi does not add OCSP/CRL
  checking on top.
- **Fuzzing.** The targets in `tests/fuzz/` run per PR for two minutes each (of the
  HTTP/3 target only the seeds) and nightly for an hour each, from a corpus that is kept
  between the nights. The HTTP/3 one covers navi's use of nghttp3, without QUIC. They do not
  cover the parsers inside OpenSSL, ngtcp2 and nghttp3, which their projects fuzz.

## Backend differences

- **chronos** now runs OpenSSL (driven over its `StreamTransport` via a memory-BIO
  pump), reaching parity with the sync/asyncdispatch backends: `tls.verify`,
  `caFile`/`caBundle`, cipher selection, TLS 1.3, mTLS client certificates, HTTP/2
  (ALPN), and HTTP/3 (`-d:naviHttp3`) all work. An invalid cipher surfaces OpenSSL's
  error rather than silently falling back.
- **navi/js** dials through the runtime's `fetch`, so the TLS handshake,
  certificate verification, and redirect mechanics are the browser's or Node's;
  navi's body cap there counts decoded bytes, as elsewhere. A WebSocket has no bound on
  what the runtime buffers: a peer that floods one can use up the memory.
