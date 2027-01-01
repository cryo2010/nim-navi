# Testing

A registry of every test in navi, what it verifies, and how it runs. navi is an
HTTP **client** with four interchangeable clients (sync/OpenSSL, asyncdispatch/OpenSSL,
chronos/OpenSSL, js/fetch), and the tests are organized so a single sans-io core
is validated once and each client is validated as a thin adapter over it. Tests
fall into six groups:

1. [Default unit + integration suite](#default-suite-nimble-test) (`nimble test`)
2. [Cross-client compile checks](#cross-client-compile-checks)
3. [Interop suites](#interop-suites) (live servers: openssl / nghttpd / Docker)
4. [Memory-safety checks](#memory-safety-checks) (leak / valgrind / sanitizers)
5. [Fuzzing](#fuzzing)
6. [Benchmarks and stress](#benchmarks-and-stress) (performance / soak; local, not per-PR)

The **CI** column says which check runs it on every PR (see
`.github/workflows/`). "local" means it is not wired into per-PR CI and is run on
demand; "nightly" runs on a schedule. A green PR is **134 checks** from
`ci.yml` (66 of them the leak-check matrix and its image build, 38 fuzz, 6
distro images, 1 TLS conformance, 1 HTTP/3, 1 packaging, 1 macOS) plus the 15
from `windows.yml`; `nightly.yml`, `fuzz.yml` and
`stress-chaos.yml` run on a schedule only.

The Linux unit test jobs run every test three times in one process, to notice tests that
fail now and then. The nightly `repeated tests` jobs do it 30 times:
`checkmate --loop=30 --loop-in-process`.

## Running at a glance

```sh
nimble test               # default unit suite via checkmate (orc)
checkmate                 # the same, run directly (scope with a path regex, e.g. `checkmate test_h1`)
checkmate --nimflags:"--mm:arc"   # same suite under the arc memory manager
# Under AddressSanitizer + UBSan (the `sanitizers` CI job; each flag is its own
# --passC/--passL because checkmate space-splits --nimflags):
checkmate --nimflags:"--mm:orc -d:useMalloc --passC:-fsanitize=address --passC:-fsanitize=undefined --passC:-fno-omit-frame-pointer --passC:-g --passL:-fsanitize=address --passL:-fsanitize=undefined"

# Packaging (the one check that does NOT compile --path:src: it installs this
# checkout as a nimble package into a throwaway nimble dir and builds consumers
# against the INSTALL, which is what #465 broke):
nimble packaging          # install + manifest + -d:ssl consumers of all three native entries
# and the -d:naviHttp3 leg, which needs the h3 toolchain (it compiles the
# installed h3client.cpp):
#   docker build -f tests/interop/http3/Dockerfile -t navi-h3 .
#   docker run --rm --entrypoint bash navi-h3 tests/packaging/installed_build.sh --h3

# Interop (each stands up a real server and exits non-zero on failure):
nimble interop            # HTTP/2 vs nghttpd (needs nghttpd + openssl)
nimble mtls               # mutual-TLS client cert + clearTlsSecrets (needs openssl)
nimble tlsFallback        # handshake-aware address fallback (needs openssl + python3)
nimble tlsVersion         # TLS min/max version pinning (needs openssl w/ TLS 1.3)
nimble happyEyeballs      # RFC 8305 address racing (needs openssl)
nimble cipherSuite        # cipher / ciphersuite selection (needs openssl w/ TLS 1.3)
nimble tlsConformance     # certificate verification: one local server per defect (needs OpenSSL 3 + python3 + chronos)
nimble tlsSabotage        # prove tlsConformance fails when verification is broken (slow; nightly)
nimble caVerify           # private CA via caFile + SAN/CN identity rules + session resumption (needs openssl + chronos)
nimble tlsPinning         # in-memory CA + SPKI pinning + verify callback + rejected-session eviction (needs openssl)
nimble tlsWriteClose      # a TLS write racing a close, asyncdispatch client (needs openssl + python3)
nimble tlsReadDuringWrite # the chronos TLS pump reads while its own write is in flight (needs openssl + python3 + chronos)
nimble tlsTruncate        # unclean TLS close vs an until-close body (needs openssl + python3)
nimble tlsBudget          # sync establishment + read budgets as single wall clocks (needs openssl + python3)
nimble connectAbandon     # an abandoned connect must not re-race the address pool (needs python3)
nimble socks              # SOCKS5 proxy + user/pass auth, all native clients (needs python3)
nimble httpConnect        # HTTP CONNECT proxy: split / oversized / 407 replies (needs openssl + python3)
nimble httpsProxy         # TLS to an https:// proxy, and the target's TLS inside it (needs openssl + python3)
nimble unixSocket         # Unix socket transport + failed-TLS teardown (needs python3 + openssl)
nimble servers            # h2 vs nginx / Caddy / h2o (needs Docker + openssl)
nimble streamConcurrent   # 50x simultaneous streamed up+down over the h2 mux (needs Docker)
nimble sse                # SSE reconnect + Last-Event-ID resume over the h2 mux (needs Docker)
nimble httpbin            # full httpbin breadth, 4 clients (needs Docker + openssl)
nimble chronosCafile      # chronos custom-CA verify (needs openssl + chronos)
nimble wsjs               # navi/js WebSocket under Node
nimble jsCookieJar        # navi/js cookie jar under Node
nimble jsMw               # navi/js included middleware (cache, rateLimit) under Node
nimble jsWsCodec          # proto/ws frame codec under Node (32-bit `int` target)
nimble jsSseRetry         # navi/js SSE reconnect delay floor + backoff under Node
nimble jsEnd              # navi/js errors at the end of a stream under Node
nimble jsUrl              # which URLs navi/js refuses, and the form of the others, under Node
nimble jsPolicy           # navi/js deadlines, noReplay and cookies of a retry under Node
nimble jsReplay           # navi/js keep-alive race replay + fetch error cause under Node
nimble live               # real public servers/CDNs (network; nightly)

# Memory safety:
nimble leak               # 800k-request heap-growth check (per mm)
nimble valgrind           # Valgrind memcheck of the TLS client path (Docker)
nimble leakSanitize       # codec-FFI (zlib/brotli/zstd) leaks under LeakSanitizer

# Fuzzing (Docker libFuzzer), benchmarks, and stress soaks:
nimble fuzz               # coverage-guided libFuzzer over every target, 60 s each
nimble bench              # client benchmark: navi vs std/httpclient, Go, Rust
nimble stressRequests     # soak: buffered request/response (verbs, compression, mw, pool/mux)
nimble stressWs           # soak: persistent WebSocket, text+binary
nimble stressSse          # soak: SSE subscribe with reconnect / Last-Event-ID resume
nimble stressStreamUpload # soak: stream 1 GiB up, server verifies checksum (hard-fail)
nimble stressStreamDownload # soak: stream 1 GiB down, client verifies checksum (hard-fail)
nimble stressMixed        # soak: all five workloads at once, one server set, shared clients
nimble stress             # short smoke of all six stress workloads
```

---

## macOS

The whole default suite, the TLS paths and HTTP/3 run natively on macOS; nothing
here needs Docker or any build configuration. `std/openssl` loads OpenSSL by
name, and `src/navi/backend/ossl_rpath.nim` records the Homebrew and MacPorts
OpenSSL 3 directories as rpaths so that name finds OpenSSL 3 rather than Apple's
LibreSSL, for this repo and for every consumer alike. So, with Homebrew:

```sh
brew install openssl@3                 # TLS
brew install brotli zstd               # the br/zstd decompression tests
brew install libngtcp2 libnghttp3      # only for -d:naviHttp3 builds
checkmate                              # the default suite
bash tests/packaging/installed_build.sh --h3 --expect-openssl3 --hardened
```

The packaging check builds consumers outside the tree against an installed copy
of the package and asserts each bound OpenSSL 3 with no `DYLD_*` set, that each
h3 consumer maps exactly one libssl, and that a hardened-runtime re-sign falls
back to LibreSSL rather than crashing (with SIP on; GitHub's runners have SIP
off, where library validation is not enforced, so CI checks only that it starts). CI runs all of it on `macos-latest` (the `macos`
job in `ci.yml`), which is Apple Silicon.

**Intel Macs: limited support.** Apple dropped Intel x86_64 in macOS Golden
Gate, and Homebrew's Intel support is Tier 3 (no bottles, every formula builds
from source, which ran past the CI job budget), so Intel macOS is not tested in
CI. navi may still work there, since `ossl_rpath.nim` still records the
`/usr/local` Homebrew prefix, but nothing verifies it. Reports and fixes are
welcome; they are not prioritized.

## Linux distros

`tests/packaging/distro_smoke.sh` runs in a stock image with the checkout
mounted: it installs only distro packages, builds Nim from the release tarball,
and requires consumers of the sync and asyncdispatch entries to bind the
distro's OpenSSL 3 by name and complete an https GET.

```sh
docker run --rm -v "$PWD:/navi:ro" debian:12 sh /navi/tests/packaging/distro_smoke.sh --remove-libssl
docker run --rm -v "$PWD:/navi:ro" alpine:3.22 sh /navi/tests/packaging/distro_smoke.sh
```

CI (the `distros` job) covers Debian 12, Ubuntu 22.04 and 24.04, Fedora and
Alpine.

## Windows

CI runs a Windows leg (`.github/workflows/windows.yml`) alongside the Linux one,
because navi has Windows-only branches -- the socket layer in the sync and
asyncdispatch clients, the X509 declarations in `openssl_ctx` (`std/openssl` hides
its whole X509 block behind `not defined(windows)`), and the codec DLL names -- that
`ci.yml` never compiles.

Everything runs under Git Bash. To run it locally you need, on `PATH`:

- 64-bit `libssl-3-x64.dll` + `libcrypto-3-x64.dll`. `nim.cfg` pins the 3.x DLL
  names on Windows (`-d:sslVersion=3-x64`), so the whole repo -- suite, examples and
  interop scripts -- agrees on one library. The OpenSSL 1.1 pair Nim bundles is EOL
  and will not be found.
- 64-bit `zlib1.dll`. The one in Nim's Windows distribution is 32-bit, so an x64
  build cannot load it. `libbrotlidec.dll` and `libzstd.dll` are needed for the
  `br`/`zstd` cases (either the vcpkg or the MSYS2 spelling; navi tries both).
- `cacert.pem`, beside the executable or on `PATH` -- the only way `std/net` finds
  CA certificates on Windows. MSYS2's `mingw64/etc/ssl/certs/ca-bundle.crt` works.

MSYS2 supplies all of these:

```sh
pacman -S mingw-w64-x86_64-{openssl,zlib,brotli,zstd,ca-certificates}
```

What the Windows leg covers, and why each part is there:

| Job | Covers |
| --- | --- |
| `test`, `compile` | The Windows-only branches. The suite is plain-TCP, but `openssl_ctx` resolves its dynlib symbols at module init, so a missing or misplaced declaration fails every binary that links it -- at startup, not on first call. |
| `examples`, `streaming`, `leak` | Real 3 MiB streamed round trips, hash-verified, and heap growth. |
| `wss` | TLS handshake plus WebSocket framing on each native client. |
| `tls-conformance` | The **certificate-verification** suite (below), as on Linux. Its default-trust-store case is Windows-specific: `std/net` reads a `cacert.pem` beside the executable first, so the test CA goes into a private copy there and never into the shared `C:\navi-runtime\cacert.pem`. |
| `interop-tls` | `caFile`, mTLS, version and cipher pinning, and the SPKI pin, in-memory `caBundle` and verify callback, which go through Windows-only FFI declarations. |

The nightly `windows: live server/CDN interop` job adds the one thing local
certificates cannot: a real public chain through `cacert.pem`.

Not runnable on a Windows runner, and staying on Linux CI: everything Docker-based
(GitHub's Windows runners cannot run Linux containers, and `jobs.<id>.container` /
`services:` require a Linux runner), everything needing nghttpd (no Windows build),
and Valgrind/ASan/LSan. Of the scripts that need python3, only `tls_conformance.sh` is
written to run here. `tls_fallback.sh` needs python3 and *exits 127 silently* when
it is missing, so it is deliberately excluded rather than allowed to pass vacuously;
`happy_eyeballs.sh` assumes a blackhole address hangs, which Windows may instead fail
fast as "network unreachable"; `connect_abandon.sh` needs python3 and a dual-homed
`localhost` (it binds one deaf listener per loopback family on the same port).

`tls_budget.sh` is excluded for a reason of its own, beyond needing python3. Its
`partial` server has to put a bare TLS record header on the wire *under* the TLS
layer, which it does with `os.write(sslsock.fileno(), ...)`; on Windows
`socket.fileno()` returns a Winsock handle rather than a C-runtime descriptor, so
that write cannot land there and the case would pass on the plain stall instead of
on the late record it exists to measure. The thresholds are tight as well: a 1700 ms
stall inside a 2000 ms budget, asserted under a 2900 ms ceiling, leaves under a
second of slack for a loaded Windows runner. The one Windows-specific branch in this
area, the WSAETIMEDOUT arm of `lastIoTimedOut`, is reached on Windows by the unit
suite: the #452 trickling-proxy case in `test_socks.nim` runs in the `test` job and
spends an armed `SO_RCVTIMEO` on a blocking socket. A bounded TLS read arms no socket
timeout; it polls a non-blocking socket, as the handshake does.

---

## Default suite (`nimble test`)

Compiles and runs every `tests/` suite matching `t*.nim` (discovery and excludes,
e.g. `tests/interop/*`, live in `.checkmate.toml`) with the **checkmate** runner.
`nimble test` invokes `checkmate`; CI runs `checkmate` directly, since nimble does
not propagate a task's exit code (nim-lang/nimble#1802). checkmate fails a `test`
that executes zero assertions, so every case must `check`/`require`/`expect`. In
CI it runs three times: the **`test`** job over the memory-manager matrix (`orc`
and `arc`) and the **`sanitize`** job under AddressSanitizer + UBSan (with
`-d:useMalloc`). All tests below are covered by those three runs.

Configuration: the repo-root `nim.cfg` adds `src` to the path and `-d:ssl`
(navi needs OpenSSL for https; library consumers must likewise build with
`-d:ssl`). Shared helper: `tests/support.nim` (in-process TCP/echo server the
end-to-end suites drive).

### Sans-io core (unit — bytes in, response out, no sockets)

| Test | Verifies |
|------|----------|
| `test_h1.nim` | HTTP/1.1 request serialization and the incremental response parser; control characters in a header, trailer or chunk line and a status that is not three digits are refused |
| `test_h2_frame.nim` | HTTP/2 frame encode/decode and SETTINGS handling |
| `test_h2_conn.nim` | Sans-io h2 client connection driven by simulated server frames: send/receive flow control, DoS limits, retry classification, max concurrent streams, CONTINUATION on send, frame padding, interim responses + trailers, connection errors, header sections over a limit with HPACK kept in step, frames on idle streams, flow control on reset streams |
| `test_h2_hpack.nim` | HPACK decode/encode against RFC 7541 Appendix C; malformed input rejected without crashing; DoS bounds enforced |
| `test_h2_hpack_corpus.nim` | HPACK decoder conformance against the http2jp/hpack-test-case corpus (multiple independent encoders, shared dynamic table) |
| `test_h2_huffman.nim` | HPACK Huffman decode/encode against RFC 7541 Appendix C.4/C.6 vectors |
| `test_ws.nim` | Sans-io WebSocket: RFC 6455 handshake, frame codec, close handshake, message assembly, and a client end-to-end pass |
| `test_sse.nim` | Sans-io Server-Sent Events parser: fields, multi-line data, comments, CRLF/CR/LF, chunk-boundary splits, BOM, persistent last-id, NUL-id and non-integer-retry rejection |

### Entry modules (end-to-end against an in-process server)

| Test | Verifies |
|------|----------|
| `test_entries.nim` | Sync entry end to end, plus config wiring: TLS session resumption, per-phase timeouts (connect/read/total), TLS version pinning, and TLS cipher selection (incl. an unusable `ciphers`/`cipherSuites` raising rather than being ignored) |
| `test_async.nim` | asyncdispatch entry end to end |
| `test_chronos.nim` | chronos entry end to end, plus chronos TLS parity now that it runs OpenSSL: an invalid cipher surfaces OpenSSL's error (not a blanket up-front reject) and `tls13` is honored rather than rejected |

### Features

| Test | Verifies |
|------|----------|
| `test_cookies.nim` | Cookie jar expiry (Max-Age and Expires), domain/path matching (RFC 6265), and the limits of the jar |
| `test_httpdate.nim` | The HTTP date parser (RFC 9110 and RFC 6265 forms, calendar arithmetic against std/times), and that 10 000 mutated headers and bodies (fixed seed) bring no Defect out of any response parser |
| `test_digest.nim` | Digest auth: the pure computation (RFC 2617 vector) and the 401-challenge/retry flow end to end |
| `test_duplex.nim`, `test_duplex_async.nim`, `test_duplex_chronos.nim` | `stream()` with a request body, one spec (`duplex_spec.nim`) on every native client over http/1.1, http/1.1 over TLS and h2, against an origin that answers while the body arrives, before it, or not at all, and records what became of each upload (`support_duplex.nim`): full duplex, backpressure, trailers both ways, early responses, failing producers, `close`/cancel/deadline/drop, no replay, no descriptor left behind, a peer that takes no more of the body. `http3/run.sh` runs the same programs over h3. `request()` with an early answer is covered as well, and so are uploads that are given up while nobody reads the response, ones that a talking server stops taking, and answers that have arrived when the writes fail |
| `test_expect.nim`, `test_expect_async.nim`, `test_expect_chronos.nim` | When an http/1.1 client sends a request body, one spec (`expect_spec.nim`) for `request()` with and without a sink and for `stream()`: only a 100 releases a body that waits for one, not a 102, 103 or 199, a final head right behind the 100 does not withhold it, a producer's chunk is on its way before the next is asked for, and a refusal in the middle of a slow upload ends it |
| `test_stream_decompress.nim` | Streaming-response decompression: the incremental decoder fed across chunk boundaries, the `stream()` path decoding a body, and stacked `Content-Encoding` |
| `test_tls_session.nim` | TLS session cache: which `CRYPTO_EX_INDEX` class the `ex_data` slot is allocated from across OpenSSL/LibreSSL versions (#439), and the insert policy driven with real `SSL_SESSION` objects -- a closed cache declining a late ticket and never reopening (#441), and a peer rejected after the handshake having its session evicted and later ones refused (#440). Also that the hop to an `https://` proxy shares neither context nor session with a target |
| `test_async_waits.nim` | How the asyncdispatch backend waits for a socket, against a peer that acts step by step: the end of a wait on a closed connection leaves the socket that got its number alone, a parked write takes nothing from the read beside it, closing ends both, a parked write survives the end of what the peer sends, and waiting neither spins nor leaks memory or handles. With std's plain `addRead` and `addWrite` the first two fail on Windows, and the parked write is lost on Linux |
| `test_tls_records_async.nim` | What one read of the asyncdispatch TLS transport takes: several of the records that are already there, not one per turn of the event loop, but no more than `maxRecordsPerRead`, and an end behind them (a close_notify, a cut, a protocol error) is kept for the next read and reported by every later one |
| `test_close_connect{,_async,_chronos}.nim` | Closing a client: it opens no connection afterwards and retries nothing, an SSE stream ends, and a request that outlives it does not leave its connection in the pool. On the async clients also a connect that is under way, waiting in the TLS handshake, for a proxy, or between two addresses: it fails at once with `ClientClosedError`, sends nothing more and leaves no TLS context behind |
| `test_bad_url{,_async,_chronos}.nim` | A URL that is not http(s), has no proper host or port, or splits the request line is refused with a `UrlError` before anything is dialled, from the caller, a middleware or a redirect, without a retry; what else a request line cannot carry is escaped alike in the request, its digest and its redirect (`bad_url_spec.nim`) |
| `test_url.nim` | What navi accepts as a URL: ports, IPv6 literals and brackets, schemes, host characters, and the form of the target that is sent |
| `test_dns{,_async,_chronos}.nim` | Name servers that do not answer (POSIX, `support_dns.c` replaces `getaddrinfo`): the timeouts, a cancel and `close` end the wait, a lost datagram does not fail the next tries, and silent names do not hold up others. On the sync client also the limits on lookups and threads, their signal mask, their memory, and a fork (`dns_spec.nim`) |
| `test_dead_address{,_async,_chronos}.nim` | Connects that come to nothing: the time they may take, also for a WebSocket and an event stream, why they failed, and that they leave no descriptor (`dead_address_spec.nim`) |
| `test_http_set{,_async,_chronos}.nim` | No request goes out over a protocol that `config.http` does not allow (#636): an `http://` URL is not dialled, a TLS server without h2 gets no request, once and without a retry, a pooled connection is not used against a set that was changed, and requests with different sets that share a connect each go by their own (`http_set_spec.nim`) |
| `test_tls_flood{,_async,_chronos}.nim` | TLS records without application data, sent faster than they are read (#632): during the handshake, by and through an https:// proxy, and instead of a response, they outlast no timeout and stop no event loop, and a response behind them arrives (`flood_tls_spec.nim`). chronos also: the answers that they ask for do not pile up in memory. Sync also: one call into OpenSSL is bounded, and an idle connection with that much waiting is not reused. The cases with KeyUpdates are skipped on LibreSSL, whose server cannot send them |
| `test_tls_config.nim` | What a `TlsConfig` is refused for before anything is dialled: a damaged certificate among good ones (#638) and a NUL in a file name, password or cipher list (#639) |
| `test_unix_path{,_async,_chronos}.nim` | Which Unix socket paths can be dialled, up to the longest (POSIX, `unix_path_spec.nim`) |
| `test_live_proxy{,_async,_chronos}.nim` | `config.proxy` and `config.unixSocket` changed on a client apply from the next request on, over a connection of its own (`live_proxy_spec.nim`) |
| `test_resolve_threads.nim` | An address is not garbled by another thread that formats one, and of a host with very many the first of both families are tried |
| `test_chronos_raises.nim` | That all of the chronos client can be used in a plain chronos `{.async.}` proc, by compiling it |
| `test_raise_leaks.nim` | That a read timeout, a truncated body, an invalid Huffman string and a refused WebSocket header free what they had built, by the size of the Nim heap |
| `test_tls_exdata.nim` | Allocating the session cache's `ex_data` index (#439) against the library the suite links: the index is valid, two allocations differ, and where `SSL_get_ex_new_index` is a real export (LibreSSL, OpenSSL 1.0.x) navi's index comes from the same SSL-class counter as a direct call's |
| `test_tls_options.nim` | Which libraries may be handed an `SSL_OP_*` bit (#444): the `SSL_OP_NO_RENEGOTIATION` number is OpenSSL 1.1.0's, and OpenSSL 1.0.x and LibreSSL spend that bit on unrelated options, so the version gate must exclude them (LibreSSL's pinned 0x20000000 included) |
| `test_tls_weak_chain.nim` | Which certificate signatures and keys navi refuses itself on a library without security levels (LibreSSL): MD5 and SHA-1, RSA-PSS by its digest, unknown algorithms, short keys, and truncated or damaged DER |
| `test_tls_identity.nim` | The "verify on, no host" refusal happens before an SSL exists (#435): both client-SSL constructors raise it ahead of `SSL_new`, rather than afterwards, which abandoned the SSL and its memory BIOs; plus the `insecureSkipVerify` and named-host paths that must still build one |
| `test_tls_secrets.nim` | In-memory TLS key material (#438): `cleanse` overwriting the bytes rather than only shortening the string (with `setLen` alone as the counter-example), and `clearTlsSecrets` clearing exactly `password`/`keyPem`/`certPem` on a config and on a live client -- after building every ALPN shape's context, leaving the caller's own copy alone, and keeping the material when the build fails; also the documented limit that a literal/`const`-backed secret cannot be wiped under arc/orc |

### WebSocket client adapters

| Test | Verifies |
|------|----------|
| `test_h2_idle.nim` | The sync client's pooled h2 connections against a scripted TLS origin (`support_h2idle.nim`), also inside an `https://` proxy: one that the server closed, gave up or broke while it was idle takes no request, a healthy one is reused with its pings and SETTINGS answered; and `parallel()` returns no response that did not arrive (GOAWAY, resets, truncation, end of the connection, timeouts) |
| `test_send_stall.nim` | The sync client against a peer that stops reading: an upload and a WebSocket send end within `timeouts.read` / `.total`, and `total` does not limit how long a WebSocket lives. Plain sockets and threads only, so it runs on every platform. A TLS record that comes byte by byte does not renew the read timeout |
| `test_chronos_cancel_write.nim` | Cancelling on chronos: `timeouts.total` and a `CancelToken` end an idempotent request on a pooled connection instead of having it replayed, and a cancelled write still goes out whole, from memory that has not been freed |
| `test_give_up_async.nim`, `test_give_up_chronos.nim` | Requests that are given up, by a timeout or a token (`give_up_spec.nim`): an upload, a streaming upload, a stream, an SSE or a WebSocket open hangs up and sends nothing more, a body read and an event stream end, `ws.close` does not wait for a stuck send, and requests that share a connect do not fail with the one that was cancelled. Also a silent WebSocket peer that is still being sent to, a reset connection, a connect that leaves a reference cycle behind (`--mm:arc` never frees one), and (Linux) a peer that is slow to take an upload. An answer that comes together with the timeout (`support_late`) leaves neither a closed connection in the pool nor an open one behind, and a handle that is dropped, also in a reference cycle, hangs up, and no cookie. An upload that was stopped never reports the end of its body |
| `test_passed.nim`, `test_passed_async.nim`, `test_passed_chronos.nim` | The body of a response that another request follows (a redirect, a digest challenge, a retried status), one spec (`passed_spec.nim`) over http/1.1 and h2: one that never ends, or is too long, holds neither the request nor, on h2, the connection, one that ends soon leaves the connection as it is, one that the caller gets is waited for, and a redirect in the middle of an upload is followed at once. None is decoded. Also for `parallel()`. The h3 twin is `testPassedBodies` in `http3/hostile_test.nim` |
| `test_hops.nim`, `test_hops_async.nim`, `test_hops_chronos.nim` | `timeouts.total` and `timeouts.attempt` are one deadline each for all requests of a call: redirect hops, the answer to a digest challenge, retries, a middleware that asks again, `parallel()`; with `stream()` through to the end of the body. `retry.noReplay` sends a request once, `retry.limit` applies to `retry.methods` only, and a redirect gets a digest answer of its own (`hops_spec.nim`) |
| `test_call_end.nim`, `test_call_end_async.nim`, `test_call_end_chronos.nim` | `timeouts.total` and `cancel()` end a call whatever its middleware does: one that calls `next` again for ever or a few times, answers in place of the error, or is still busy; an outer middleware is unwound, `parallel()` ends too, and on chronos so does a call whose caller is cancelled, or with a step that ignored an earlier cancellation (`call_end_spec.nim`) |
| `test_give_up.nim` | The same for the sync client's dropped streams, WebSockets and clients, and `drain` on a cancelled token. An open that fails on a new connection leaves no descriptor behind |
| `test_dropped.nim`, `test_dropped_async.nim`, `test_dropped_chronos.nim` | Clients that are dropped without `close` (`dropped_spec.nim`), over cleartext, TLS and h2: out of scope, in a reference cycle, with a stream still open, or by `del` and `clear` of a `Table` and `reset`, for a type named by `typeof` too. The connections end at the server, and the TLS contexts and sessions are freed. The same for streams and WebSockets that leave a `Table` |
| `test_h2_outcome.nim`, `test_h2_outcome_chronos.nim` | What an h2 request or tunnel send comes to (`h2_outcome_spec.nim`): an answer that comes before the body is out is returned, also when the connection is lost afterwards; an error of the body producer keeps its type; tunnel bytes stay in order under a small window; a send that never went out raises; a request counts as sent once it is written; the keepalive spares a peer that takes an upload and notices one that hangs |
| `test_h2_give_up.nim`, `test_h2_give_up_chronos.nim` | An h2 stream whose request is given up is reset at once and gives back its slot; one that has not been written yet never is (`h2_give_up_spec.nim`). Behind a write that the peer does not take (`support_h2blocked`), a request that is given up sends nothing at all, and one that is not is reported as never sent when the connection dies |
| `test_h2_answer.nim`, `test_h2_answer_async.nim`, `test_h2_answer_chronos.nim` | Bad h2 answers end to end (`h2_answer_spec.nim`): malformed ones are errors, a POST whose answer has begun is sent once whatever follows, and a complete answer survives a connection error behind it. A header section over a limit costs its own stream only, `timeouts.read` is a `TimeoutError` and runs only while somebody waits, a connection that stays silent gets no more requests even if each gives up sooner, a refused request is sent again twice at most also on a new connection, a WebSocket waits for a free stream, and those who share a failed connect get an error each |
| `test_remembered.nim` | An error that a handle remembers, or that many wait for, is raised again and again without its trace growing or linking it to itself |
| `test_streamed.nim`, `test_streamed_async.nim`, `test_streamed_chronos.nim` | What `stream()`, sinks and `sse()` make of a response, one spec (`streamed_spec.nim`) on every native client over http/1.1 and h2, against an origin that answers by path (`support_streamed.nim`): bodies that expand to a thousand times their size and more, lists of content codings, headers that fit the body handed out, `maxResponseBytes`, `timeouts.total` and cancellation while a body is decoded, handles that are closed or dropped under a read or by their own body producer, event streams that end while they wait to reconnect or, with their client, for the next event, blanks around a `Last-Event-ID`, and a `Defect` in a sink, a producer or `trailersAtEnd`, which reaches the caller, through a middleware too, and closes the connection. On the sync client also sinks and body producers that use the client. `http3/run.sh` runs the same programs over h3 |
| `test_sse_end.nim`, `test_sse_end_async.nim`, `test_sse_end_chronos.nim` | The error that ended an event stream is raised by every later `next`, and a cancelled `next` loses no event; on chronos it ends also while a read that was given up is still ending |
| `test_ws_end_async.nim`, `test_ws_end_chronos.nim` | The end of a WebSocket (`ws_end_spec.nim`): its error is raised by every later read, a timed-out or cancelled read loses nothing, it carries on when its client is closed (over h3: `testOutlivingWebSocket` in `http3/hostile_test.nim`), reading goes on beside a stuck send, a peer that floods the client with pings and takes no answer is a timeout and never an end, and so is one that answers no http/2 PING, and the keepalive spares a peer that takes a long send |
| `test_big_timeouts.nim`, `test_big_timeouts_async.nim`, `test_big_timeouts_chronos.nim` | Every timeout at `high(int)`, `low(int)` or -1 works (`big_timeouts_spec.nim`) |
| `test_unsent.nim` | The progress check behind `timeouts.read` (`backend/unsent`): a level backlog is not a stall if data was accepted, small sends do not extend a read, a backlog the peer works through does; and the length of one TLS write fits a C int |
| `test_ws_closed.nim`, `test_ws_closed_async.nim`, `test_ws_closed_chronos.nim` | WebSockets on every native client: after a close (`ws_closed_spec.nim`), empty frames (`ws_empty_spec.nim`), no `SIGPIPE` from a server that has gone (POSIX), and what each side may put on the wire over h1 and h2 (`ws_wire_spec.nim`, against `support_wspeer.nim`): the handshake with the credentials and cookies it carries, limits, cut-off and skipped messages, a `Defect` in the sink of a `drain`, a reader beside a `receive`, what has arrived when writes fail, streamed writes, close codes and UTF-8 |
| `test_ws_async.nim` | Async WebSocket client (navi/asyncdispatch) against an in-process echo server built from the same sans-io core |
| `test_ws_chronos.nim` | chronos WebSocket client (navi/chronos) against the same in-process echo server |

---

## Cross-client compile checks

navi's four entries are guarded to different clients, so each must be built the
way its consumers will build it. These jobs are compile-only unless noted.

| Check | CI | Verifies |
|------|----|----------|
| `compile` job (`nim check`, matrix orc/arc) | **yes** (`compile entries`) | `navi`, `navi/asyncdispatch`, and `navi/chronos` each type-check with `-d:ssl` (the OpenSSL/ALPN path the plain-TCP unit suite never builds) under both memory managers |
| `nim js src/navi/js.nim` | **yes** (`compile navi/js`) | The js entry compiles under the JavaScript backend (the only job that builds it) |
| `tests/js_fallback_{async,chronos}.nim` | **yes** (`compile navi/js`) | A library written on navi/asyncdispatch or navi/chronos also builds under `nim js`, where the entry falls back to navi/js (portable middleware/config/params) |
| `tests/interop/jsws.sh` | **yes** (`compile navi/js`) | navi/js WebSocket client runs under Node 22+ (global WebSocket) against a native echo server; an exception in a streaming block closes the connection |
| `tests/js_ws_codec.nim` | **yes** (`compile navi/js`) | The sans-io WebSocket codec compiles under `nim js` and its RFC 6455 vectors pass under Node. navi/js does not use `proto/ws` at runtime, but js is navi's only 32-bit-`int` target, so this is where the 64-bit frame-length guards (#285) meet an `int` that can actually truncate |
| `tests/js_core.nim` | **yes** (`compile navi/js`) | Parts of `navi/core` under Node: a server's dates and numbers must not overflow a 32-bit `int` |
| `tests/interop/js_policy.sh` | **yes** (`compile navi/js`) | navi/js: `timeouts.total` spans the retries and the middleware of a call, a middleware that calls `next` for ever included, and `timeouts.attempt` a stream, an expiry is a `TimeoutError`, `retry.noReplay` sends once, a retry sends the cookies the answer before it set |
| `tests/interop/js_end.sh` | **yes** (`compile navi/js`) | navi/js: after an error every read of a streamed body or an event stream raises it again, and a cancel token ends both |
| `tests/interop/js_hostile.sh` | **yes** (`compile navi/js`) | navi/js under Node against a server that sends missing, broken or endless bodies, or nothing: every request ends in time, with the documented result or error. Also what navi itself has to see to there: one request for a body from a producer, the runtime's `Content-Length`, at most one copy of a body, `close()` during a request, turns for the event loop under many events, no browser cookies with Digest |
| `tests/interop/js_cookiejar.sh` | **yes** (`compile navi/js`) | navi/js opt-in cookie jar replays a cookie across requests under Node (undici has no cookie store), and the default does not |
| `tests/interop/js_mw.sh` | **yes** (`compile navi/js`) | navi/js `mw.cache` keeps credentials, cookies and redirects apart and `mw.rateLimit` takes nothing from requests that gave up, a call keeps the settings it began with, and a middleware may send a request that it has built, under Node |
| `tests/packaging/installed_build.sh` | **yes** (`packaging`; its `--h3` leg as a step of `HTTP/3 interop`) | A consumer built against the **installed** package rather than `--path:src`. Installs the working tree into a throwaway nimble dir, asserts every non-.nim build input under `srcDir` arrived (what a `{.compile.}` pragma or a `staticRead`/`slurp` names in any of the spellings Nim accepts, including the `("x.cpp", "-flags")` tuple, the `{.compile("x.c").}` call form, the paren-less `staticRead "x"` and any of them wrapped across lines; what those C/C++ sources `#include` transitively; and every file with a build-input extension), then compiles and runs a hello world on `navi`, `navi/asyncdispatch` and `navi/chronos` against that install, asserting from the compiler's own module list that it read the install and never the checkout. The `--h3` leg repeats it with `-d:naviHttp3`, which is the step that hands the installed `h3client.cpp` to the C++ compiler, so it runs in the h3 toolchain image. This is the only check that can see an `installExt` gap: #465 shipped `h3client.cpp` without `h3client.h` and every other job stayed green |

---

## Interop suites

Each stands up a real server (openssl `s_server`, the nghttp2 reference, or
containers) and runs navi's client against it, exiting non-zero on failure. The
per-PR ones live in the **`interop`**, **`multiserver`**, and **`httpbin`** CI
jobs, plus **`tls-conformance`** and **`tls-transports`**; the `interop` job runs its
rows as sequential steps, so any one failing turns the single `nghttpd interop
(http/2)` check red (read the job log for the failing step). A script whose chronos
leg is optional skips it with a note when the package is missing, except under CI
(`CI` set), where that is a failure. File streaming additionally has its
own **`streaming`** matrix job (four separate checks) — see the row below and the
[File streaming](#file-streaming) coverage summary.

| Suite (script → driver) | CI | Verifies |
|------|----|----------|
| `run.sh` → `nghttpd_{sync,async}.nim` | **yes** (`interop`) | HTTP/2 against nghttpd (nghttp2 reference): navi's HPACK **encoder**, ALPN, real h2 wire framing, multiplexing, receive-side flow control, PADDED-flag handling (a second nghttpd runs with `-b` padding), and a streamed body upload (`body = producer`) over h2 (sync and the async mux) |
| `mtls.sh` → `mtls.nim`, `tls_clear_secrets.nim` | **yes** (`interop`) | Mutual TLS: an `openssl s_server -Verify 1` rejects clients without a CA-signed cert, exercising `TlsConfig.certFile`/`keyFile` in every accepted encoding (PEM, encrypted PEM, PKCS#12, DER, encrypted PKCS#8 DER, in-memory PEM). The same server then drives `clearTlsSecrets` (#438) on all three native backends: the in-memory credential (plain and encrypted, plus a file-based one with a passphrase) is wiped out of a LIVE client and every request is made afterwards, so a server that mandates a client certificate proves the eagerly built contexts are what keeps mTLS working -- covering both ALPN shapes, the no-op with no credential (which must still be refused by the server), and a malformed credential raising while leaving the material intact |
| `tls_fallback.sh` → `tls_fallback.nim` | **yes** (`interop`) | Handshake-aware address fallback (sync): a dead endpoint (accepts TCP then drops the handshake) plus a good TLS server on the same port; navi falls through to the good address |
| `tls_version.sh` → `tls_version{,_async}.nim` | **yes** (`interop`) | TLS version pinning: TLS-1.2-only and TLS-1.3-only servers; a `minVersion`/`maxVersion` pin excluding the server's version fails the handshake, on all three native clients |
| `happy_eyeballs.sh` → `happy_eyeballs.nim` | **yes** (`interop`) | Happy Eyeballs (RFC 8305): a blackholed first address (192.0.2.1, SYN dropped) plus a good server; navi races the addresses and reaches the good one in ~the attempt delay instead of stalling |
| `connect_abandon.sh` → `connect_abandon.nim` | **yes** (`interop`) | An abandoned connect (#443), asyncdispatch and chronos: `deaf_tcp_server.py` accepts and never speaks on both loopback families on one port, so `localhost` is a two-address Happy-Eyeballs pool whose winner stalls the TLS handshake. When `connectMs` fires, exactly one connection may ever have reached the origin: the abandoned `establish` must stop rather than drop that address and re-race the rest with a fresh TCP connect and SSL_CTX/handshake. The chronos leg is the control (structured cancellation). Needs a dual-homed localhost (127.0.0.1 + ::1) |
| `cipher_suite.sh` → `cipher_suite{,_async}.nim` | **yes** (`interop`) | Cipher selection: servers pinned to one TLS 1.2 cipher and one TLS 1.3 ciphersuite; `TlsConfig.ciphers`/`cipherSuites` honored (matching name connects, non-matching fails the handshake), on all three native clients |
| `tls_conformance.sh` → `tls_conformance.nim` | **yes** (`TLS conformance`; `windows: TLS conformance`; a step of the `macos` job) | Certificate verification against a throwaway PKI, on all three native clients: see [Certificate verification](#certificate-verification) |
| `tls_sabotage.sh` | nightly (`TLS conformance sabotage`) | That the suite above can fail: it runs against copies of `src/` with parts of the verification removed, and must fail in the cases each one breaks |
| `ca_verify.sh` → `ca_verify.nim`, `host_verify.nim`, `host_wildcard.nim`, `tls_resume.nim` | **yes** (`interop`) | Private-CA verification: a server cert signed by a throwaway CA; navi (sync) trusts it via `TlsConfig.caFile` and rejects the same server without the CA (system trust lacks that root). Then the identity rules: a matching subject CN must not rescue a SAN mismatch (all three native clients) and partial wildcards are refused (sync). Then TLS session resumption on the second connection (all three) |
| `http_connect.sh` → `http_connect{,_async}.nim` | **yes** (`TLS transport interop`) | HTTP CONNECT to a verified TLS origin, all three native clients: a 200 split across two TCP segments, one larger than a single read, and a 407, which must surface as the proxy's status line |
| `https_proxy.sh` → `https_proxy.nim`, `https_proxy_leak.nim` | **yes** (`TLS transport interop`) | An `https://` proxy (#483), all three native clients. The proxy and the target have certificates that are valid for their own name only. Verified: h1 and h2 inside the tunnel with 5 MiB each way, WebSocket, SSE, http targets, resumption on both layers; each way to refuse the proxy, after which its log must show no request byte; that pins, the callback, the client certificate and `insecureSkipVerify` stay with the target; where the credentials go; 407, junk, stalls at every stage, trickled bytes and truncation. On macOS it runs a second time on Apple's LibreSSL. `https_proxy.sh leaks` runs a loop of good and failing connections under Valgrind (Linux) |
| `socks5.sh` → `socks5{,_async}.nim` | **yes** (`TLS transport interop`) | SOCKS5 with no auth, user/pass and wrong credentials, all three native clients. The origin is plain http: this covers the SOCKS handshake; `tls_conformance.sh` covers TLS behind it |
| `unixsocket.sh` → `unixsocket{,_async,_tls,_tls_leak}.nim` | **yes** (`TLS transport interop`) | Unix domain sockets: plain http on all three native clients; TLS on chronos, where a certificate for another name must be refused with the TLS reason (#420); and on asyncdispatch, 40 failed handshakes that must leak no descriptor (#427, needs `/proc`, so Linux) |
| `send_stall.sh` → `send_stall.nim` | **yes** (`TLS transport interop`) | Uploads and WebSocket sends to a peer that stops reading, or reads slowly but steadily, over plain TCP, TLS and an `https://` proxy, h1 and h2, all three native clients: each ends within `timeouts.read` / `.total` or completes, frames started together stay in order, and an h2 connection outlives a cancelled upload |
| `tls_stall.sh` → `tls_stall.nim` | **yes** (`TLS transport interop`) | Cancellation through the chronos TLS pump (#430): a server that handshakes and never answers; the read and total timeouts must reach the caller, with no request replayed on a second connection |
| `tls_pin.sh` → `tls_pin.nim`, `tls_reject_resume.nim` | **yes** (`interop`) | SPKI pinning, an in-memory `caBundle` and the `verifyCallback` against a private-CA server, plus session hygiene after a rejection (#440): on all three native backends, pinned to TLS 1.2 and to TLS 1.3, two sequential requests through one client where the FIRST is refused post-handshake (wrong pin, or a callback that refuses once) must leave the second doing a FULL handshake -- `openssl s_server -www` names the session state in the page it serves, and a control scenario that rejects nothing must report `Reused` so a `New` really is the eviction |
| `highfd.sh` → `highfd.nim` | **yes** (`interop`) | Readiness waits above `FD_SETSIZE` (sync, POSIX): the client burns ~1100 descriptors with `dup(2)` so its socket lands above 1024, then requests with a read timeout armed (the only case that reaches the readiness wait). Built fortified, so the pre-#429 `select()` wait aborts in glibc's `FD_SET` instead of corrupting memory quietly. Needs room above 1024 descriptors (`docker run --ulimit nofile=4096:4096` if the image's hard limit is lower) |
| `tls_truncate.sh` → `tls_truncate.nim` | **yes** (`interop`) | Unclean TLS close (#426), all three native clients: a python TLS server answers with a body delimited only by the close and then cuts the connection with a RST or a bare FIN instead of a `close_notify`; navi must raise rather than return the short body, on the buffered drain and on the streamed reader. The same run checks the regression side: the same body ended with `unwrap()` is delivered, a short `Content-Length` body still reports the parser truncation, a keep-alive pair is unaffected, and an `openssl s_server -www` page (until-close, closed cleanly) still arrives |
| `h2_mux.sh` → `h2_mux.nim` | **yes** (`interop`) | Requests on shared h2 connections, asyncdispatch and chronos, against `h2_mux_server.py` (python3, no packages): a POST answered in full before its body is out, on a connection that is then reset, returns that answer and is processed once; `close` ends the connections that a refused stream or a GOAWAY left behind; a WebSocket `close` that is cancelled still closes its connection (chronos) |
| `tls_read_during_write.sh` → `tls_read_during_write.nim` | **yes** (`interop`) | The chronos TLS pump keeps reading while one of its own writes is in flight (#444): a python TLS server greets the client and then stops reading, and its listening socket carries a tiny `SO_RCVBUF` so a 4 MiB `write` is guaranteed to park inside `transport.write` holding the pump's write lock. Drives `ChronosTls` directly (the defect is in the pump, not in an HTTP layer) and asserts the greeting reaches `readSome` while that write is still blocked |
| `tls_budget.sh` → `tls_budget.nim` | **yes** (`interop`) | Establishment and read budgets as single wall clocks (#442, sync): three python TLS servers driven by `stall_tls_server.py`. A handshake-deaf one accepts the TCP connection and never answers the ClientHello, so a bounded handshake can only end at navi's own budget and must do so as `TimeoutError` with the connect wording (under `timeouts.connect` and under a bare `timeouts.total`). A second one goes silent after the request and then writes a bare TLS record header late in the read budget, so the readiness wait is woken by bytes carrying no application data and `SSL_read` has to recv again: the run asserts the read ends at the budget instead of buying a second full window (the pre-fix stall was ~2x `timeouts.read`, and overshot `timeouts.total` by as much). A healthy third server is the control for both handshake paths, bounded (poll-driven, non-blocking) and unbounded (plain blocking `SSL_connect`) |
| `streaming.sh` → `streaming_client.nim` (+ `streaming_server.nim` for h1) | **yes** (`file streaming …`, 4 checks) | File streaming (sync) as a matrix of protocol × direction: for http/1.1 (a local Nim server) and http/2 (nghttpd), upload via a streamed body (`body = producer`) and download via `stream()`/`each`. Each check asserts the transfer used that protocol (`res.httpVersion`) and the bytes hash-match a 3 MiB original |
| `servers.sh` → `servers_{sync,async}.nim` | **yes** (`multiserver`) | h2 client against three unrelated stacks (nginx, Caddy/Go, h2o) over TLS via docker compose, plus the chronos h1+TLS leg; ALPN negotiation and a 256 KiB body (receive flow control) |
| `streaming_concurrent/` (`nimble streamConcurrent`) | local | Concurrent streaming (navi/asyncdispatch): fires N (default 50, `NAVI_CONCURRENT_N`) simultaneous streamed downloads, then uploads, then a mixed batch, over one h2 connection against the FastAPI server; verifies every transfer by SHA-1 and asserts they all multiplexed onto a single connection (`openedConnections == 1`). Docker compose, one command |
| `sse/` (`nimble sse`) | **yes** (`SSE reconnect interop`) | SSE reconnection (navi/asyncdispatch): a FastAPI SSE server drops the connection after 3 events per request, so the client must reconnect and resume from Last-Event-ID to receive all 10 events in order over the h2 mux. Also exercises the SSE client shutdown (close joins the mux). Docker compose, one command |
| `ws_h3/run.sh` → `client{,_chronos,_sync}.nim` + `client_noconnect{,_chronos,_sync}.nim` | **yes** (`HTTP/3 interop`) | WebSocket over HTTP/3 Extended CONNECT (RFC 9220) against an aioquic h3 origin, on all three native clients. Three parts: the normal path opens the CONNECT tunnel and echoes frames, refuses a subprotocol or an extension that was not offered, and reads a tunnel that is reset, ended or lost as 1006 (`ends.inc`), and a second origin whose SETTINGS advertises `ENABLE_CONNECT_PROTOCOL=0` (it would still answer a CONNECT with 200) proves navi waits for the peer's SETTINGS and refuses to submit the CONNECT at all, failing fast with the same `ProtocolError` the h2 path raises (#393). In the third (`backpressure.nim`) the origin grants no flow-control window: a send waits, within `timeouts.read` and `.total`, until there is room or the tunnel ends, memory does not grow, and `receive` goes on meanwhile. Needs a `-d:naviHttp3` toolchain + aioquic: the image of `http3/run.sh`, see the header of `run.sh` |
| `http3/run.sh` → `*_test.nim` | **yes** (`HTTP/3 interop`) | The whole HTTP/3 leg (`-d:naviHttp3`) against a Caddy h3 origin: verified GETs, SPKI pins and `verifyCallback`, IP-literal origins (iPAddress SAN, no SNI), transparent Alt-Svc dispatch, request trailers, multiplexing, streaming, requests that are given up (`giveup_test.nim`, against an upstream that stays silent), a failed connect that many share (`connect_error_test.nim`), handles that nobody closes and requests that end beside others on their connection, uploads that are given up, servers that go silent, leave or refuse, and idle connections that the server closed or gave up (`handles_test.nim`, against `handles_origin.py`, also under ASan), the shared `SSL_CTX` cache, and an fd/heap leak check that also runs under ASan+UBSan. Certificate verification has its own suite here (`verify.sh`, below). The ALPN gate probes (`alpn_test.nim`, `alpn_async_test.nim`, `alpn_chronos_test.nim`, #445) additionally need a peer Caddy cannot be -- an aioquic listener that completes the handshake and selects no ALPN protocol (`noalpn_server.py`) -- and assert, once per opener (each drives its own handshake loop and teardown), that navi refuses it pre-submit as a plain `QuicError` and closes with crypto_error(no_application_protocol). The duplex upload legs run the unit suite's `test_duplex*` programs against another aioquic peer (`duplex_server.py`), the sync and asyncdispatch ones also under ASan+UBSan. The streamed-response legs do the same with `test_streamed*` and `streamed_server.py`. `last_words.nim` uses the same peer to check, on each client, that what a server sent before it closed the connection is still heard. Build and run it as one image: `docker build -f tests/interop/http3/Dockerfile -t navi-h3 . && docker run --rm navi-h3` |
| `httpbin.sh` → `httpbin_test.nim`, `httpbin_js.nim` | **yes** (`httpbin`) | Full httpbin breadth (every method, bodies, auth, redirects, decompression, cookies) behind Caddy (TLS+h2) across all four clients; also streaming download via `stream()`/`each` on all four and streamed body upload (`body = producer`) on the native clients (buffered on js); offline (never published to the host) |
| `chronos_cafile.sh` → `chronos_cafile.nim` | **yes** (`TLS transport interop`; `interop-tls` on Windows) | Custom-CA verification on chronos (`TlsConfig.caFile`): a server cert signed by a private CA is accepted with that CA and refused without it, and a connect timeout must not swallow the TLS reason (#420) |
| `live.nim` (`nightly.yml`) | nightly (Linux and Windows) | Real public servers/CDNs (Google, Cloudflare, …) to catch h2/TLS bugs only independent stacks provoke, and the only check of public chains against the default trust store on Windows. Network noise is a SKIP; a rejected certificate is a failure, and so is a run in which no site was OK. Never a per-PR gate |

### Certificate verification

`tls_conformance.sh` replaces the badssl.com checks (#481) with servers of its own,
so it needs no network. It builds a new PKI on every run, one defect per certificate,
and confirms with `openssl verify` that each certificate is bad for exactly the
intended reason before it starts.

- **Chain and validity:** valid through an intermediate (accepted), expired, not yet
  valid, self-signed, untrusted root, missing intermediate, expired intermediate,
  an issuer that is not a CA, a client-only EKU, an altered signature, a weak leaf.
  A new root cross-signed by an old, weak one: accepted with the new root trusted, alone
  or beside the old one, and refused with only the old one.
- **Identity:** wrong DNS name, wrong IPv4 address, wrong IPv6 address, and the right
  one of each accepted; SNI sent for names and not for IP literals.
- **Other ways to open a connection:** through a CONNECT proxy, through a SOCKS5 proxy,
  over `wss`, over a Unix socket (not on Windows), after a redirect from a good origin,
  with no timeouts set (the sync client then runs a different, blocking handshake), and
  with a verify-off and a verify-on client in one process. Each of these is tested with
  two bad certificates, a wrong DNS name and an expired one, not with the whole list.
- **After the handshake:** a session cached with verification off is resumed with it on,
  directly, without timeouts, through both proxies, over `wss` and over a Unix socket, with
  a wrong DNS name and an expired certificate (plus a wrong IP address, directly). A resumed handshake carries no certificate,
  so OpenSSL checks nothing in it and only navi's own `verifyPeer` is left to refuse. The
  server confirms that the session was resumed and that no application data followed. A
  good certificate's session is accepted. SPKI pins are also checked over a Unix socket.
- **Trust store:** `caFile` replaces the default roots, `SSL_CERT_FILE` and
  `SSL_CERT_DIR` are each ignored on these clients (`openssl verify` first confirms
  that what they offer would be accepted if honoured), and a private CA added to the
  default store is accepted with no `caFile` while the same binary refuses it with the
  store unmodified.

"The request raised" is not accepted as proof, since a dead server raises too. Every
bad server must first answer 200 with verification off. With it on, navi must report
the exact X509 code, and the server must have seen one connection attempt, the
expected TLS alert, and not one byte of application data (the request carries an
`Authorization` header). The number of cases executed is asserted.

Set `NAVI_OPENSSL` to choose the `openssl` binary (3.0 or later; LibreSSL will not do).
The default-store case never edits a real store. On Linux it bind-mounts a bundle over
the system one inside a private mount namespace, which needs root or `sudo`; on
Windows it uses a `cacert.pem` beside a copy of the test binary. On macOS a small
library, `tls_store_redirect.c`, is loaded into the client process alone
(`DYLD_INSERT_LIBRARIES`) and opens the bundle where the client opens
`/etc/ssl/cert.pem`; it needs no privileges, and pointing it at an unchanged copy of the
store must change nothing. macOS also runs the whole suite with the sync client on
Apple's LibreSSL, navi's fallback there, plus weak keys and a TLS 1.1 server, which
OpenSSL 3 refuses by its security level and navi has to refuse itself there. Linux and macOS compare the store's hash afterwards.
`NAVI_TLS_REQUIRE_DEFAULT_STORE=1`, which every CI job sets, turns a skip into a failure. A machine without IPv6 loopback prints a SKIP for the IPv6 cases, and
fails under CI.

On Windows a client's TLS alert can be lost when the connection resets, so there the
suite retries up to three times when the server recorded a reset. Only the server's
record gets that second chance: the client's own error must be right every time.

**Sabotage.** `tls_sabotage.sh` checks the checker: it breaks one part of a temporary
copy of `src/` at a time and requires the suite to fail in the cases that part protects.
navi checks the certificate's name and chain twice, inside the handshake and again after
it in `verifyPeer`, and each layer hides the loss of the other from a full handshake. So
the script also removes each one alone, per backend and, on the async backends, per
connect path (TCP and Unix socket). Without the in-handshake name check, every
wrong name must still be refused, by `verifyPeer`, with its own message. Without
`verifyPeer`, the `resumed` cases must accept the bad certificate, which is what gives
its absence away. These edits exist only in the script's copy of the tree: navi has no
option, define or environment variable that removes a layer. Unit tests also
call `verifyPeer` on a session whose handshake checked nothing.

**HTTP/3** verifies in separate C++ code, after the QUIC handshake, so the results above
say nothing about it. `tests/interop/http3/verify.sh`, part of the `HTTP/3 interop` job,
runs the expired, not-yet-valid, wrong-name, wrong-address (IPv4 and IPv6),
missing-intermediate, non-CA issuer,
untrusted-root and self-signed cases on all three clients. Each needs the X509 code in the `QuicTlsError`
and an origin that saw no request, nor the end of the handshake, but did receive the TLS
alert for that defect; so do a wrong pin, a refusing verify callback, an empty
certificate list and a signature by another key. The suite then gives one host several
addresses, some silent, some refusing, some with an expired certificate, and checks which
one is used, how long that takes, which error is reported when none works, and that
nothing is left open after a win, a timeout or a cancellation. An origin that asks for a
client certificate must get it once accepted and never when refused. `socket_faults.c`
makes the UDP socket fail with EPERM, EMSGSIZE and ECONNREFUSED before and after the
server has answered, and origins that go silent, reset or hang up check the time limits.
`run.sh` runs all of it a second time under ASan+UBSan with leak detection, which only
the asyncdispatch fallback and close steps go without (a comment there says why). A
closed client must open no QUIC connection, cache no TLS context and give up the connects
under way. It also checks the
default store, where this leg does honour `SSL_CERT_FILE`, and that a refused h3 origin
falls back to a verified h2 one. `hostile.sh`, which `run.sh` runs for orc, arc and ASan,
is about a server that is authentic but hostile, or a network that is: answers before the
request is out, lost packets, floods, endless headers and bodies, refused bodies,
connections that fail or go idle between requests, endpoints that never answer, malformed
responses and what error each failure is. Each test
is a process of its own on each client, so that a crash is the failure of one test. A few,
such as `testGivenUpHandshake`, are about memory that is used after it was freed, which only
the ASan run is sure to see.
`verify_sabotage.sh` is the sabotage check of both, also
nightly; `ci.yml` runs it with `--check`, which only makes sure that each of its edits still
finds the text it replaces. The image's toolchain is pinned by commit, version and digest so an upstream
release cannot break the check (see [Pinned inputs](#pinned-inputs)).

### File streaming

Streaming is verified per **client × direction**, always by hashing the transfer
against the original. Upload uses a pull-based body producer (`body = producer`); download uses
the `stream()` handle: `stream(url)` returns a headers-first `StreamResponse`, and
`each`/`drain` pull the body chunk by chunk.

The download `chunk` is per client: `string` on the native clients (sync,
asyncdispatch, chronos), moved out of navi's read buffer with no copy, and
`seq[byte]` on js (its bytes come from a JS Uint8Array). The consumer is awaited on
the async clients, so a slow consumer applies cooperative backpressure: over h2
the stream's receive window is only replenished (`ackRecv`) after each chunk is
taken, so the peer stalls that one stream without blocking the mux reader or the
other multiplexed streams; over h1 the awaited consumer pauses the read loop. The
`nghttpd_async` interop asserts a 256 KiB body reaches `each` in **more than one
call** (incremental, not buffered whole) and that the mux heap stays flat across
5000 requests (no leak or deadlock in the drain path). Handle lifetime is covered
per client: a full drain returns the connection to the pool (and it is reused),
and a failed drain closes rather than pools it.

| | `navi` (sync) | `navi/asyncdispatch` | `navi/chronos` | `navi/js` |
| --- | :---: | :---: | :---: | :---: |
| Download (`stream`/`each`) | ✓ | ✓ | ✓ | ✓ |
| Upload (`body = producer`) | ✓ | ✓ | ✓ | ✓ buffered |

Where each is exercised:

- **Dedicated `streaming` job** (4 checks) — sync, both directions, over http/1.1
  and http/2, asserting the protocol and a 3 MiB hash match (`streaming.sh`).
- **httpbin job** — download via `stream()`/`each` on all four clients;
  streamed body upload (`body = producer`) on the three native clients, and buffered on js
  (`httpbin_test.nim` builds for sync/async/chronos, `httpbin_js.nim` for js).
- **nghttpd `interop` job** — streamed body upload (`body = producer`) over real h2 on the
  sync client and the async mux, plus the incremental `each` drain over the mux.
- **Backpressure (sans-io, `test_h2_conn`)** — the flow-control gating an awaited
  `each`/`drain` consumer relies on: a `sinkMode` stream holds its stream
  `WINDOW_UPDATE` past the replenish threshold until `ackRecv` releases it (a normal
  stream replenishes eagerly, as the control case), so a slow consumer stalls the
  peer. Also covers incremental `takeBody` drain and the running-total size cap.
- **Fairness (`test_h2_fairness`, `test_h2_fairness_chronos`)**: the h2 mux's drain
  budget (#461): a download whose whole body is already queued is drained next to an
  upload on the same mux (`support_h2flood`, 64 KiB peer windows). The upload is
  parked on its first window and the peer's grant for the rest is already unread in
  the client's socket when the drain starts (the test blocks its thread while the
  peer writes it), so nothing depends on the peer thread's speed: the drain must
  give the loop a turn per 64 KiB of body (~122 for 8 MB; 0-1 before the budget)
  and the upload must move within the first MiB of it (before the budget, not
  until the 4 MiB window ack).
- **Close after a complete response (`test_h2_close_drain`, `test_h2_close_drain_chronos`,
  shared `h2_close_drain_spec`, `support_h2close`)**: a peer sends a whole 2 MB body
  with END_STREAM (optionally a GOAWAY) and closes 150 ms later, while a CPU-bound or
  awaiting consumer is still pulling the queue; the consumer must get every byte and a
  clean end. With no END_STREAM (a tunnel's last frames) it must get every queued
  byte before "connection closed".
- **Unit** — `test_entries`/`test_async`/`test_chronos` cover headers-first,
  full-drain-pools-and-reuses, failed-drain-closes, and an incremental cap;
  `test_stream_decompress` decodes a streamed body through `each`.
- **Event-loop fairness (`test_fairness_async`, `test_fairness_chronos`, shared
  `fairness_spec`)**: the transport's time slice (#462). Two tests drive a raw
  connection through `recvSome` (a flood from `support_fair`) and `sendAll` (a
  draining sink) with per-chunk CPU slower than loopback, next to a 1 ms ticker. On
  chronos those calls complete in place (4.4's `fastRead`, `fastWrite`) and each
  test fails with the yield removed from its entry point or with
  `-d:naviFairSliceUs=2000000000`. asyncdispatch's plaintext `recv`/`send` always park
  and its in-place path is TLS, which these tests do not use, so there they
  pass either way: its transport wiring is covered only by the mixed stress cell.
  The exception is Windows, where a plaintext WSASend completes in place and the
  upload test is a real control for asyncdispatch too (one tick in 300 ms while
  `sendAll` used the string `send`, whose callback completion looked like a park).
  A third test issues two un-awaited `sendAll` calls on one connection with the
  slice spent and a fresh slice in between, and asserts a mirroring peer gets them
  in call order (it failed on both backends while the write yielded before writing).
- **Unwritten-stream cancel (`test_h2_unsent_cancel_chronos`, `support_h2rst`)**: a
  chronos request cancelled while its HEADERS wait on the mux's send chain or the
  fairness yield sends no RST_STREAM (the peer, which treats a RST on an idle stream
  or a falling stream id as a connection error, stays up for the next request); a
  sender cancelled in the middle of the chain does not let the one behind it
  overtake; an upload chunk cancelled before its write gives its connection-window
  credit back, so a later body of exactly the peer's 64 KiB window (the peer never
  sends WINDOW_UPDATE) still completes (the chunk is a future the test completes
  once the HEADERS write is done, and a callback behind the mux's continuation
  cancels it on the yield, so no step depends on a write completing in place); control: a request cancelled after its
  HEADERS went out is still RST.

`navi/js` **buffers** a streamed request body (`body = producer`) (drains the producer, then sends one body):
`fetch` cannot reliably stream a request body. See the client matrix in the
README.

---

## Memory-safety checks

navi holds C resources (OpenSSL `SSL_CTX`, zlib/brotli/zstd contexts), so leaks
need more than a Nim-heap check. Each runs under both memory managers where a
reference cycle could differ (`arc` does not collect cycles).

| Check | CI | Verifies |
|------|----|----------|
| `sanitize` job → `checkmate` (ASan/UBSan nimflags) | **yes** (`sanitizers`) | The whole default suite rebuilt under AddressSanitizer + UBSan (`-d:useMalloc`): heap overflows, use-after-free, and UB in the sans-io parsers a passing test would hide. Leak detection off (short-lived test processes leak by design) |
| `leak.nim` (matrix orc/arc) | **yes** (`leak check`) | Every verb + `request` in a 100,000× loop (800k requests) against an in-process keep-alive server; asserts the Nim heap stays flat (an orc/arc gap would mean a reference cycle) |
| `leak_valgrind.nim` (matrix orc/arc, Docker) | **yes** (`valgrind leak check`) | navi's HTTPS request loop under Valgrind memcheck; fails on any definite/indirect leak (e.g. a per-connection `SSL_CTX` that `getOccupiedMem` and LeakSanitizer miss) |
| `leak_sanitize.nim` | **yes** (`leak check (codec FFI…)`) | Codec-FFI leaks LeakSanitizer sees but `getOccupiedMem` cannot: zlib / libbrotlidec / libzstd contexts a dropped `=destroy`/defer would leak (`detect_leaks=1`) |
| **leak-check matrix** (`tests/leakcheck/`, Docker) | **yes** (65 checks + 1 image build) | Per-scenario, per-target leak check of the full client surface (see below) |

### Leak-check matrix

`leak.nim`/`leak_valgrind.nim` cover the plain GET path; this matrix drives every
client surface (h1/h2, streaming up/down, compressed bodies, SSE, WebSocket) on
every client and looks for a leak that is specific to a protocol or a teardown
path. One `tests/leakcheck/runner.nim` (native) / `js_leak.nim` (js) opens a fresh
client each iteration, runs one scenario, and tears it down fully; a leak-free
navi then leaves nothing behind.

- **Native** (`sync`, `asyncdispatch`, `chronos`), each cell under one of:
  - **Valgrind** (`--leak-check=full`, definite/indirect only) **plus
    `--track-fds=yes`** so a leaked socket or cert file fails too. `navi.supp`
    suppresses only the event loop's own control fds (epoll/eventfd/timer/signal),
    which live for the whole process; a navi-owned leak is fixed, not suppressed.
  - **ASan + UBSan** (`-fsanitize=address,undefined -d:useMalloc`), leak
    detection off (Valgrind owns leaks; ASan owns memory-safety + UB).
- **js**: `nim js` cannot be run under Valgrind/ASan, so `js_leak.nim` runs under
  `node --expose-gc` and asserts the V8 heap and the `/proc/self/fd` count are
  both flat across a long scenario loop.

Scenario/target coverage follows navi's real capabilities: h2 is TLS+ALPN only, so
there are no http2-plaintext cells and `chronos` (BearSSL, h1-only) is excluded
from the pure-h2 GET but still runs the streaming/SSE scenarios over h1+TLS; the js
client buffers request bodies and the runtime owns h2, so it has no stream-up or
http2-GET cells. A local FastAPI/Hypercorn server (`tests/leakcheck/server.py`,
plaintext h1 + TLS h1/h2) serves every scenario. Run one cell locally:

```sh
docker build -f tests/leakcheck/Dockerfile -t navi-leakcheck .
docker run --rm navi-leakcheck valgrind asyncdispatch streamdownc
docker run --rm navi-leakcheck sanitize sync http1s
docker run --rm navi-leakcheck js wss
```

---

## Pinned inputs

CI and the Docker images build from fixed inputs, so a run changes only when a commit
does, and an upstream account that is taken over cannot put new code into them. Nothing
is downloaded from nim-lang.org.

| Input | Pinned by | Where | Moved by |
|---|---|---|---|
| GitHub Actions | commit | `.github/workflows/`, `.github/actions/` | Dependabot |
| Base images | digest | every `Dockerfile` and `docker-compose.yml` | Dependabot |
| Rust crates (benchmark client) | version and checksum | `Cargo.lock`, built with `--locked` | Dependabot |
| npm packages (documentation site) | version and hash | `docs/package-lock.json`, installed with `npm ci` | Dependabot |
| Python packages | version and hash | `requirements.txt`, locked from `requirements.in` | Dependabot |
| Nim | build and SHA-256; digest for the `nimlang/nim` image | `setup-nim`, `distro_smoke.sh`, the Dockerfiles | `pins.py bump nim`, `nim-image` |
| Nim packages | commit | `tests/packaging/nimble_deps.sh`, and nowhere else | `pins.py bump <package>` |
| OpenSSL, nghttp3, ngtcp2 | commit | the three HTTP/3 Dockerfiles | `pins.py bump <library>` |
| actionlint; MSYS2's OpenSSL | digest; version | `ci.yml`; `setup-navi-windows` | `pins.py bump actionlint`, `msys2-openssl` |
| Node | version (`setup-node` gets it from GitHub's `node-versions`, without a hash of ours) | `ci.yml`, `windows.yml`, `docs.yml` | `pins.py bump node`, in the 22 line |

**Who bumps, and when.** Once a month, Dependabot opens at most one pull request per group
(actions, images, compose images, Python, Rust, npm), for releases at least a week old, and the
`pins` workflow lists everything else that has a newer release in one issue. To act on it:

```sh
python3 tests/packaging/pins.py outdated      # the same list, with a link to each diff
python3 tests/packaging/pins.py bump openssl  # rewrites every place that repeats the pin
```

Read the diff, then open a pull request: CI is the test of the bump. Nothing merges by
itself, and no workflow has a token that could. Do not wait for the month when a pinned
input gets a security fix.

- `nimble_deps.sh` is how every job and image installs a Nim package. It fetches the
  pinned commit, installs it with nimble offline, and fails unless exactly that commit is
  there afterwards, with that commit's files: it compares them, also for a package that was
  installed earlier. (A program nimble compiled, checkmate, is not compared.) `nimble
  install` alone exits 0 when it installed nothing and takes
  whatever a tag, or a dependency's newest release, points at.
- CI builds with Nim 2.2.10, the oldest version `navi.nimble` accepts, so moving that pin
  leaves the declared minimum untested unless the minimum moves too.
- vortex is left out of the list: its commit is part of what stress numbers are compared
  under, so it moves only on purpose (`bump vortex <commit>`).
- To change a Python requirement, edit `requirements.in` and run, in its directory and
  with the Python its image has, `pip-compile --allow-unsafe --generate-hashes
  --strip-extras requirements.in`.
- Not pinned: distro packages from apt, Homebrew and MSYS2 (OpenSSL aside), and the stock
  images of the `distros` job, whose point is what users have today.

`pins.py check` runs on every pull request (`pinned inputs and workflow lint`) and needs
PyYAML. `pins_test.py` proves that each of these can fail:

- **Workflows and actions**, read as YAML, so spelling does not matter. Every `uses:` is a
  commit with its `# vX.Y.Z`, or an action in `.github/actions`; every image in
  `container:`, `services:` and `docker run` has a digest, is built here, or is one of the
  `distros` stock images; every `*-version:` input is exact. Permissions, and the events
  that may start a workflow, are what `pins.py` lists. Checkouts keep no credentials.
- **Commands** in `run:` steps and in `RUN`. Each one, also inside `$(...)`, a pipe or an
  `if`, has to be on the list in `tests/packaging/policy.py`, so a download nobody has
  looked at fails however it is written. An image may not use `ADD`, a `RUN` flag, a
  heredoc or a `# syntax=` line.
- **Commands in `*.sh` files**: only those that name a program that can fetch (`curl`,
  `git`, `pip`, `docker`, ...) have to be on the list, and a shell may not run text it is
  piped or `eval`s. A command name put together from variables, or a download inside a
  Python or Nim program, is not seen. Neither is what `navi.nimble`'s tasks run.
- **Images**: every `FROM` and compose `image:` has a digest, and every Dockerfile is built
  for pull requests by `ci.yml` or `images.yml`, whose path filter covers what it copies.
- **Archives**: `setup-nim` and `distro_smoke.sh` are run with a fake download, which they
  have to refuse before unpacking it.
- **Repeated pins** agree, `requirements.txt` files are locked by hash, and Dependabot knows
  every directory it should look at.

Whether a pinned commit is the release it is labelled with takes the network:
`pins.py verify` looks up every action, Nim package, HTTP/3 library and Nim archive. The
`pins` workflow does that every week, and fails and opens a "Pinned tag moved" issue if one
is not; a pull request does it for the pins it changes. Docker tags are not compared: they
move with every rebuild, and the digest is the pin.

The `images` workflow builds the images no other job does, with nim-lang.org unreachable:
for a pull request that changes how they are built, and every Monday, because they also
copy `src/`, and two of them compile OpenSSL.

---

## Fuzzing

Coverage-guided libFuzzer over the code that reads what a server sends. Each target states
what must hold for any input, for example that a response does not depend on how TCP cut it.
The targets, the settings and what to do with a finding: [tests/fuzz/README.md](tests/fuzz/README.md).

| Task | CI | Verifies |
|------|----|----------|
| `replay <target>` | **yes** (one per target; HTTP/3 in the h3 job) | The committed seeds and the nightly corpus under ASan/UBSan with GCC: fast and deterministic, so a regression on a known input fails |
| `fuzz <target>` | **yes** (one per target, not HTTP/3) | 120 s of fuzzing, from the corpus of the nightly runs; a finding is uploaded |
| `fuzz runner self-test` | **yes** | That the runner reports planted bugs of every kind, and a broken run as broken |
| `fuzz.yml` | nightly | An hour per target with 4 workers, the corpus kept from night to night, a coverage report, and an issue for each failure; and that the runner reports a planted bug |
| `nimble fuzz`, and `fuzzHttp1`, `fuzzHttp2`, `fuzzHttp3`, `fuzzWs`, `fuzzSse`, `fuzzFields`, `fuzzDecode`, `fuzzClient` | local | The same in Docker, with the time, the workers and the intensity of your choice |

---

## Benchmarks and stress

Performance and soak, run on demand (never a per-PR gate — Docker, long runtimes,
and 1 GiB transfers are too heavy for CI).

### Benchmarks

Performance measurement, not pass/fail (CI does not gate on throughput).

| Task | Verifies |
|------|----------|
| `nimble bench` | Dockerized HTTP-client benchmark: navi vs `std/httpclient`, Go, and Rust |

### Stress tests

Focused, Dockerized soak tests under `tests/stress/`, split by **workload** (what
the client does) rather than protocol. Each runs many navi clients against **N TLS
servers** (FastAPI/hypercorn for h1/h2; a Caddy front for h3), distributes requests
across them, and prints a status-code + RSS report every interval. Responses are
tallied into a counter and **discarded** (never retained), so memory stays flat over
a multi-hour soak; three cells verify a streamed checksum and **fail hard** on any
mismatch -- `streamUpload`, `streamDownload`, and the two stream slices of
`mixed`. The async clients fan out many parallel requests.

| Task | Workload |
|------|----------|
| `nimble stressRequests` | Buffered GET/POST/PUT at `/echo`: bodies, req/resp compression, an `x-stress` middleware, connection pooling/mux |
| `nimble stressWs` | Persistent WebSocket echo, text + binary frames under sustained load |
| `nimble stressSse` | SSE subscribe under load; the server drops mid-stream, exercising navi's reconnect + Last-Event-ID resume |
| `nimble stressStreamUpload` | Stream 1 GiB up (pull-based `body = producer`, constant memory); the **server** verifies the SHA-1 and the client hard-fails on mismatch |
| `nimble stressStreamDownload` | Stream 1 GiB down (`stream()`/`each`, hashed and discarded); the **client** verifies against `x-sha1` and hard-fails on mismatch |
| `nimble stressMixed` | All five of the above **concurrently**, against one set of servers and through the **same `Navi` instances**, so a bulk stream and many small `/echo` requests share a pooled connection (the #444 shape). On h3 the ws slice is the exception: it shares the instances and the loop but dials its own QUIC origin, so not a connection. Each slice keeps its own verification, its own counter and its own zero-work check; the counters are never summed. Defaults `NAVI_STREAM_BYTES` to 256 MiB, since a stream sharing connections with 20 other workers may not finish 1 GiB inside a 60 s cell |
| `nimble stress` | Short smoke of all six (20 s cells, 64 MiB streams) |

Each task builds one image and runs the **client × protocol** matrix inside the
container. The four clients map to `sync` / `asyncdispatch` / `chronos` (one async
source, built twice) / `js` (Node); a cell whose client can't do the workload is
**skipped with a printed reason** (see gaps below), not silently. `nimble` does not
propagate a task's exit code (nim-lang/nimble#1802): read the final
`== <workload>: all cells passed ==` banner, or run the `docker run` directly for an
honest exit code. A matrix in which **every** cell was skipped (say `NAVI_CLIENT=sync`
with `mixed`) prints `== <workload>: NO CELLS RAN ==` and exits 1, so a run that did
no work never reads as a pass.

**Configuration** — every knob is a `NAVI_*` env var:

| Var | Default | Meaning |
|------|---------|---------|
| `NAVI_PROTO` | `h2` | `h1` \| `h2` \| `h3` \| `all`. `all` iterates h1+h2+h3 (and uses the h3 image). `h3`/`all` build the heavier `Dockerfile.h3` (ngtcp2/nghttp3/OpenSSL-3.5 + Caddy) and a `-d:naviHttp3` client |
| `NAVI_CLIENT` | `all` | `sync` \| `asyncdispatch` \| `chronos` \| `js` \| `all` |
| `NAVI_SERVER_COUNT` | `5` | Number of server instances; requests round-robin across them |
| `NAVI_SECONDS` | `60` | Runtime per (client × protocol) cell |
| `NAVI_CLIENT_COUNT` | `3` | Concurrent navi client instances per cell |
| `NAVI_CONCURRENCY` | `8` | In-flight requests per client (async fan-out width) |
| `NAVI_REQ_COMPRESSION` | `gzip` | Request body encoding: `none` \| `gzip` \| `deflate` (native only; octet/text bodies only) |
| `NAVI_RESP_COMPRESSION` | `gzip` | Response encoding requested via `x-want-encoding`: `none` \| `gzip` \| `deflate` \| `br` \| `zstd` |
| `NAVI_CONTENT_TYPES` | `octet,text,json,form` | csv restricting the `/echo` body rotation; an unknown token hard-fails at startup |
| `NAVI_REPORT_SECONDS` | `60` | Report cadence |
| `NAVI_STREAM_BYTES` | `1073741824` | Streaming transfer size in bytes (1 GiB); lower for a local smoke. `nimble stressMixed` defaults it to 256 MiB and `nimble stress` to 64 MiB |
| `NAVI_RECYCLE` | `0` | `1` lowers the server's keep-alive limits so it GOAWAYs / idle-closes pooled connections mid-soak, exercising navi's recycle + retry path |
| `NAVI_KEEPALIVE_MAX` | `1000000000` | hypercorn `keep_alive_max_requests` (`200` under `NAVI_RECYCLE=1`) |
| `NAVI_KEEPALIVE_TIMEOUT` | `NAVI_SECONDS + 3600` | hypercorn `keep_alive_timeout` (`2` under `NAVI_RECYCLE=1`) |
| `NAVI_WS_H3_PORTBAND` | `3000` | `mixed` + h3 only: the aioquic WebSocket origins sit at `NAVI_BASE_PORT + band + i`, beside the Caddy front |
| `NAVI_RUN_ID` | the PID of the nim process running the task | Isolation id for the docker image tag (`navi-stress:<id>`) and container name (`navi-stress-<workload>-<id>`), so several runs can go in parallel without clobbering one another; `[A-Za-z0-9_.-]`, 1-64 characters |
| `NAVI_CHAOS*` | off | The opt-in misbehaving-server sidecar and its leak bounds: `NAVI_CHAOS`, `_CONC`, `_SEED`, `_PORTBAND`, `_WATCHDOG`, `_FD_SLACK`, `_HEAP_SLACK_MB`, `_RSS_SLACK_MB`, `_SELFTEST`. Documented in [`tests/stress/README.md`](tests/stress/README.md) |

(`NAVI_WORKLOAD` is set by each task; `NAVI_HOST` / `NAVI_BASE_PORT` /
`NAVI_CERT` are set internally by `run.sh`.)

Example — a 10-minute h1/h2/h3 requests soak on chronos, reporting each minute:

```sh
NAVI_SECONDS=600 NAVI_PROTO=all NAVI_CLIENT=chronos \
  nimble stressRequests
```

**Client/protocol gaps** (skipped with a reason, not run):

- `js` + `streamUpload` — `fetch` cannot stream a request body (navi/js buffers it,
  which would defeat a 1 GiB soak), so there is no js upload client. For the same
  reason the js `mixed` cell mixes four of the five workloads and folds the upload
  share into its download slice.
- `sync` + `mixed` is skipped for want of a source. The sync client is blocking,
  so a genuinely concurrent mix needs either `--threads:on` with a thread per
  slice or an interleaved step loop like `syncChaosStep`; deliberately not built
  yet.
- `h3` on `js` — js/undici has no HTTP/3. (HTTP/3 runs on sync, asyncdispatch, and chronos.)
- `h3` without a `-d:naviHttp3` build — use the h3 image (selected automatically when
  `NAVI_PROTO=h3`).
