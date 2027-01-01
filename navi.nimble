# Package

version       = "0.11.0"
author        = "Craig Younker"
description   = "A fast HTTP/1.1-3 client with TLS, streaming, SSE and WebSockets"
license       = "MIT"
srcDir        = "src"
installExt    = @["nim", "cpp", "h"]   # ship the HTTP/3 driver, h3client.cpp AND the
                                       # h3client.h it includes, so a downstream
                                       # -d:naviHttp3 build can compile it (#465)
# An extension list, not installFiles: nimble has honoured installExt since long
# before 0.16 (it is what already ships the .cpp), it needs no update when the
# backend is renamed or moved, and it keeps the rule "this is a build input" in
# one place. The cost is that a new extension (a .hpp, a .inc, a staticRead'd data
# file) has to be added here; tests/packaging/installed_build.sh fails on exactly
# that, by installing this package and diffing it against src/.


import std/strutils   # the NAVI_VORTEX_* build-arg checks in runStress

# Dependencies

requires "nim >= 2.2.10"
requires "checksums >= 0.2.2"   # MD5 + SHA-256 (sha2 API) for Digest auth; 0.2.2 is the tested floor

# Optional: only needed when you `import navi/chronos`. That client runs OpenSSL
# for TLS (like sync/asyncdispatch), so an https build needs `-d:ssl`.
# requires "chronos >= 4.0.0"

task test, "Run the unit test suite (via checkmate)":
  # checkmate discovers, compiles, and runs the tests/ suite (config in
  # .checkmate.toml: pattern t*.nim, excluding tests/interop). It is the same
  # runner CI uses. Install it with:
  #   nimble install "https://github.com/cryo2010/nim-checkmate"
  #
  # WARNING: `nimble` does not propagate a task's exit code (nim-lang/nimble#1802)
  # -- on this nimble a failing test still makes `nimble test` exit 0. A failure
  # is visible in the output, but CI runs `checkmate` directly so a real failure
  # actually fails the job.
  exec "checkmate"

task packaging, "Packaging check: install this checkout as a package and build consumers against it":
  # The one check that does not compile `--path:src`, where the whole checkout is
  # present: it installs the working tree into a throwaway nimble dir, asserts
  # every non-.nim build input under src/ arrived (the `installExt` above), and
  # compiles AND runs a consumer of each native entry against that install. The
  # `-d:naviHttp3` leg additionally compiles the installed h3client.cpp, which is
  # what #465 broke, so it needs the ngtcp2/nghttp3/OpenSSL-3.5 toolchain -- run
  # that one in the h3 image:
  #   docker build -f tests/interop/http3/Dockerfile -t navi-h3 .
  #   docker run --rm --entrypoint bash navi-h3 tests/packaging/installed_build.sh --h3
  #
  # NB: nimble does not propagate a task's exit code (nim-lang/nimble#1802), so a
  # failure shows in the output but this exits 0; CI runs the script directly.
  exec "bash tests/packaging/installed_build.sh"

task leak, "Memory-growth check: every verb + request in a 100,000x loop":
  # Not in the default `test` suites (800k requests); its own PR job. NAVI_MM
  # selects the memory manager, NAVI_LEAK_ITERS the loop count.
  let mm = getEnv("NAVI_MM", "orc")
  exec "nim c -r -d:release --hints:off --mm:" & mm & " tests/leak.nim"

task leakSanitize, "LeakSanitizer check of the codec FFI (needs clang + libbrotli/libzstd)":
  # Catches C-side leaks getOccupiedMem can't see (zlib/brotli/zstd contexts).
  # On Linux, ASan enables LeakSanitizer at exit by default (detect_leaks=1).
  exec "nim c -r --mm:orc -d:useMalloc --hints:off " &
       "--passC:\"-fsanitize=address\" --passL:\"-fsanitize=address\" " &
       "tests/leak_sanitize.nim"

task valgrind, "Valgrind leak check of the TLS client path (Docker; Linux valgrind)":
  # Valgrind is Linux-only; the Docker image gives a reproducible run from any
  # host (macOS included). Fails on any definite/indirect leak. NAVI_MM selects
  # the memory manager (default orc; arc also flags reference-cycle leaks).
  let mm = getEnv("NAVI_MM", "orc")
  exec "docker build -f tests/valgrind/Dockerfile -t navi-valgrind ."
  exec "docker run --rm -e NAVI_MM=" & mm & " navi-valgrind"

proc runId(): string =
  # NAVI_RUN_ID isolates concurrent runs (vortex's VORTEX_RUN_ID): it suffixes the
  # image tag and names the container, so two `nimble stress*` or `nimble fuzz*`
  # launched at once neither re-tag each other's image out from under a running
  # container nor leave a watcher with no name to `docker ps --filter` on. Defaults to
  # the PID of the nim process running this task, which lives for the whole run, so the
  # six workloads of one `nimble stress` share an id. The id lands in a docker tag and a
  # container name, so it is held to the characters both accept ([A-Za-z0-9_.-], leading
  # alphanumeric) and refused loudly otherwise, before any build is paid for.
  result = getEnv("NAVI_RUN_ID").strip()
  if result.len == 0: result = gorgeEx("echo $PPID").output.strip()
  if result.len > 64 or result[0] notin {'a'..'z', 'A'..'Z', '0'..'9'} or
     not result.allCharsInSet({'a'..'z', 'A'..'Z', '0'..'9', '_', '.', '-'}):
    quit("NAVI_RUN_ID must be 1-64 characters of [A-Za-z0-9_.-] starting with " &
         "a letter or digit (got '" & result & "'); it names a docker image tag " &
         "and container")

proc runFuzz(selection: string) =
  # Build the fuzz image and run targets in it (Docker, because libFuzzer's runtime ships
  # with clang on Linux but not on macOS). HTTP/3 has an image of its own, with its
  # libraries: if both are needed, they run one after the other. tests/fuzz/run.sh does the
  # work and explains the NAVI_FUZZ_* settings; the targets and their groups are in
  # tests/fuzz/targets.txt. The corpus, the findings and the coverage reports stay on the
  # host, under tests/fuzz/.
  #
  # NB: nimble does not propagate a task's exit code (nim-lang/nimble#1802), so this exits 0
  # even on a finding. Read the last line, `== fuzz: all targets ok ==` or `== fuzz:
  # FAILURES ... ==`, or run the container directly: its exit code is right.
  putEnv("NAVI_FUZZ_TARGET", selection)        # by name, so that no shell sees the value
  let needed = gorgeEx("bash tests/fuzz/run.sh --images")
  if needed.exitCode != 0: quit(needed.output)
  let kinds = needed.output.splitWhitespace
  let image = "navi-fuzz:" & runId()
  var mounts = ""
  for dir in ["corpus", "findings", "coverage"]:
    mkDir "tests/fuzz/" & dir
    mounts &= " -v \"$(pwd)/tests/fuzz/" & dir & ":/navi/tests/fuzz/" & dir & "\""
  for kind in kinds:
    let dockerfile = if kind == "h3": "tests/interop/http3/Dockerfile --target fuzz"
                     else: "tests/fuzz/Dockerfile"
    let latest = if kind == "h3": "navi-fuzz:h3" else: "navi-fuzz"
    exec "docker build -f " & dockerfile & " -t " & latest & " -t " & image & "-" & kind & " ."
  var run = "rc=0"
  for kind in kinds:
    run &= "; docker run --rm --name navi-fuzz-" & runId() & mounts &
      (if kinds.len > 1: " -e NAVI_FUZZ_PART=" & kind else: "") &
      " -e NAVI_FUZZ_TARGET -e NAVI_FUZZ_MODE -e NAVI_FUZZ_SECONDS -e NAVI_FUZZ_JOBS" &
      " -e NAVI_FUZZ_INTENSITY -e NAVI_FUZZ_SEED -e NAVI_FUZZ_INPUT " & image & "-" & kind &
      " || rc=1; docker rmi " & image & "-" & kind & " >/dev/null 2>&1"
  if kinds.len > 1:
    run &= "; if [ $rc = 0 ]; then echo '== fuzz: all targets ok =='" &
           "; else echo '== fuzz: FAILURES, see above =='; fi"
  exec run & "; exit $rc"

task fuzz, "Fuzz every target, or those in NAVI_FUZZ_TARGET, 60 s each (Docker libFuzzer)":
  runFuzz(getEnv("NAVI_FUZZ_TARGET", "all"))
task fuzzHttp1, "Fuzz the HTTP/1.1 response parser":
  runFuzz("http1")
task fuzzHttp2, "Fuzz HTTP/2: frames, HPACK, Huffman, the connection and the mux, against a hostile server":
  runFuzz("http2")
task fuzzWs, "Fuzz the WebSocket frames, messages and handshake":
  runFuzz("ws")
task fuzzSse, "Fuzz the event-stream parser":
  runFuzz("sse")
task fuzzFields, "Fuzz URLs, redirects, cookies, header fields and the building of requests":
  runFuzz("fields")
task fuzzDecode, "Fuzz the decompression of bodies":
  runFuzz("decode")
task fuzzClient, "Fuzz the asyncdispatch and chronos clients, proxy handshakes and the response cache":
  runFuzz("clients")
task fuzzHttp3, "Fuzz HTTP/3: the client's C++ half with nghttp3, against a hostile server":
  runFuzz("http3")

proc runStress(workload: string) =
  # Build the stress image and run one workload, passing every NAVI_* knob
  # through. The h3 image (with the ngtcp2/nghttp3/OpenSSL-3.5 toolchain, Caddy
  # and the vortex origin) is used when NAVI_PROTO is h3 or NAVI_SERVER is vortex;
  # a plain hypercorn h1/h2 run uses the light image.
  # Client x protocol are iterated inside the container (run.sh). NB: nimble does
  # not propagate a task's exit code (nim-lang/nimble#1802), so a failure shows in
  # the output but this exits 0 -- run the docker command directly, or read the
  # final "== <workload>: all cells passed ==" banner, for CI-grade pass/fail.
  # `all` includes h3, so it needs the h3 image (ngtcp2/nghttp3/OpenSSL 3.5 + Caddy)
  # too -- that image is a superset and serves h1/h2 as well.
  #
  # NAVI_SERVER=vortex needs it for a different reason: vortex serves TLS and
  # HTTP/3 from one build (there is no TLS-without-QUIC configuration of it), so
  # vortex_server links the same ngtcp2/nghttp3/OpenSSL-3.5 trees and lives only
  # in that image. Keeping it out of the light one is deliberate: a plain
  # hypercorn h1/h2 run must not pay for a server it does not use.
  let proto = getEnv("NAVI_PROTO", "h2")
  let server = getEnv("NAVI_SERVER", "hypercorn")
  let h3 = proto == "h3" or proto == "all" or server == "vortex"
  let dockerfile = if h3: "tests/stress/Dockerfile.h3" else: "tests/stress/Dockerfile"
  # The id goes into the container's environment too (see `runId`).
  let runId = runId()
  putEnv("NAVI_RUN_ID", runId)
  let repo = if h3: "navi-stress-h3" else: "navi-stress"
  let image = repo & ":" & runId
  let container = repo & "-" & workload & "-" & runId
  # The vortex build-args, forwarded only to the image that has them: VORTEX_REF
  # pins the nim-vortex commit (the Dockerfile's default is the pinned sha; bump
  # it deliberately) and VORTEX_RUNTIME picks vortex's handler runtime, which is
  # fixed per image build rather than per cell.
  #
  # Both are validated here and single-quoted, because they are interpolated
  # into a shell command line: an unset or empty value is the normal case (the
  # Dockerfile's own defaults apply, so neither check can break it), but a
  # non-empty one must be exactly what the Dockerfile expects. VORTEX_REF has to
  # be a full 40-character sha: a branch or tag name would be baked into the
  # layer cache and never move again, so the image would keep serving whatever
  # that name meant the first time. VORTEX_RUNTIME is checked here rather than
  # only inside the RUN, so a typo costs nothing instead of a full image build.
  var buildArgs = ""
  if h3:
    let vref = getEnv("NAVI_VORTEX_REF").strip()
    let vrt = getEnv("NAVI_VORTEX_RUNTIME").strip()
    if vref.len > 0:
      if vref.len != 40 or not vref.allCharsInSet(HexDigits):
        quit("NAVI_VORTEX_REF must be a full 40-character commit sha (got '" &
             vref & "'); a branch or tag name would be cached forever by Docker")
      buildArgs &= " --build-arg 'VORTEX_REF=" & vref & "'"
    if vrt.len > 0:
      if vrt notin ["sync", "async", "chronos"]:
        quit("NAVI_VORTEX_RUNTIME must be sync, async or chronos (got '" &
             vrt & "')")
      buildArgs &= " --build-arg 'VORTEX_RUNTIME=" & vrt & "'"
  # Tagged twice: the per-run tag is what this run uses, and the plain repo name
  # (what `docker build -t navi-stress` by hand has always produced) keeps the
  # image alive for the next build's cache once the per-run tag is dropped
  # below. A concurrent run that built a different image moves the plain tag to
  # its own; this run's container is unaffected, it holds the image by id.
  exec "docker build" & buildArgs & " -f " & dockerfile & " -t " & repo &
       " -t " & image & " ."
  # The per-run tag is removed after the run whatever its outcome, so parallel
  # runs do not pile up tags; the exit code is the container's, as before (nimble
  # still does not propagate it, see above). A run killed from outside leaves its
  # tag behind, which `docker rmi <image>` cleans up.
  exec "docker run --rm --name " & container & " -e NAVI_RUN_ID" &
       " -e NAVI_WORKLOAD=" & workload &
       " -e NAVI_PROTO -e NAVI_CLIENT -e NAVI_SERVER -e NAVI_SERVER_COUNT" &
       " -e NAVI_SECONDS -e NAVI_CLIENT_COUNT -e NAVI_CONCURRENCY" &
       " -e NAVI_REQ_COMPRESSION -e NAVI_RESP_COMPRESSION -e NAVI_CONTENT_TYPES" &
       " -e NAVI_STREAM_BYTES -e NAVI_REPORT_SECONDS -e NAVI_LOG_ERRORS" &
       " -e NAVI_RECYCLE -e NAVI_KEEPALIVE_MAX -e NAVI_KEEPALIVE_TIMEOUT" &
       " -e NAVI_SSE_DROP_EVERY" &   # both servers read it; see tests/stress/README.md
       " -e NAVI_VORTEX_THREADS -e NAVI_VORTEX_HEADER_TIMEOUT" &  # vortex origin only
       " -e NAVI_H3_CTX_CACHE" &   # 0 rebuilds the h3 SSL_CTX per connection (#454)
       " -e NAVI_WS_H3_PORTBAND" &   # the mixed+h3 ws band (aioquic origins)
       " -e NAVI_CHAOS -e NAVI_CHAOS_CONC -e NAVI_CHAOS_SEED -e NAVI_CHAOS_PORTBAND" &
       " -e NAVI_CHAOS_WATCHDOG -e NAVI_CHAOS_FD_SLACK -e NAVI_CHAOS_HEAP_SLACK_MB" &
       " -e NAVI_CHAOS_RSS_SLACK_MB -e NAVI_CHAOS_SELFTEST " & image &
       "; rc=$?; docker rmi " & image & " >/dev/null 2>&1; exit $rc"

task stressRequests, "Stress: buffered request/response soak (verbs, compression, auth, mw, pool/mux)":
  runStress("requests")
task stressWs, "Stress: persistent WebSocket text+binary under load":
  runStress("ws")
task stressSse, "Stress: SSE subscribe under load with reconnect / Last-Event-ID resume":
  runStress("sse")
task stressStreamUpload, "Stress: stream 1 GiB up, server verifies checksum (hard-fail on mismatch)":
  runStress("streamUpload")
task stressStreamDownload, "Stress: stream 1 GiB down, client verifies checksum (hard-fail on mismatch)":
  runStress("streamDownload")
task stressMixed, "Stress: all five workloads concurrently against one server set (shared clients + connections)":
  # A smaller default transfer than the dedicated stream tasks use. The two
  # stream slices share NAVI_CLIENT_COUNT instances (and their pooled
  # connections) with 20 other workers, so a 1 GiB transfer can easily not
  # complete inside a 60s cell; 256 MiB leaves the stream checks room to pass at
  # the default NAVI_SECONDS. NAVI_STREAM_BYTES still overrides it for a soak.
  #
  # On h3 the ws slice is the one slice that may not share a connection with the
  # rest, and that depends on NAVI_SERVER: under the hypercorn default Caddy
  # cannot bridge an h3 Extended CONNECT, so run.sh puts aioquic ws origins on
  # NAVI_WS_H3_PORTBAND beside the Caddy front and the ws slice dials those;
  # under NAVI_SERVER=vortex there is no band, because one process terminates the
  # h3 Extended CONNECT on the same port as the other four routes.
  if not existsEnv("NAVI_STREAM_BYTES"): putEnv("NAVI_STREAM_BYTES", "268435456")
  runStress("mixed")

task stress, "Stress smoke: all six workloads, short + small (a quick everything-works check)":
  # Discoverability + a fast smoke of the whole set. Defaults to 20s cells and a
  # 64 MiB stream unless overridden; set the NAVI_* knobs for a real soak,
  # or run a single stress<Workload> task.
  if not existsEnv("NAVI_SECONDS"): putEnv("NAVI_SECONDS", "20")
  if not existsEnv("NAVI_STREAM_BYTES"): putEnv("NAVI_STREAM_BYTES", "67108864")
  for w in ["requests", "ws", "sse", "streamUpload", "streamDownload", "mixed"]:
    runStress(w)

task interop, "Run the nghttpd HTTP/2 interop suite (needs nghttpd + openssl)":
  # Starts the nghttp2 reference server over TLS+h2 and runs navi against it.
  exec "bash tests/interop/run.sh"

task tlsFallback, "Handshake-aware address fallback test (needs openssl + python3)":
  # A dead endpoint + a good TLS server on the same port; navi must fall through.
  exec "bash tests/interop/tls_fallback.sh"

task tlsVersion, "TLS min/max version pinning enforcement (needs openssl with TLS 1.3)":
  # TLS 1.2-only and TLS 1.3-only servers; navi's min/max version pins must be honored.
  exec "bash tests/interop/tls_version.sh"

task happyEyeballs, "Happy Eyeballs address racing (needs openssl)":
  # A blackholed first address + a good server; navi must race past the blackhole.
  exec "bash tests/interop/happy_eyeballs.sh"

task cipherSuite, "Cipher-suite selection enforcement (needs openssl with TLS 1.3)":
  # Servers pinned to one TLS 1.2 cipher / one TLS 1.3 ciphersuite; pins must hold.
  exec "bash tests/interop/cipher_suite.sh"

task caVerify, "Private-CA (TlsConfig.caFile) verification, sync client (needs openssl)":
  # A server cert signed by a throwaway CA: navi must trust it via caFile and
  # reject it without the CA (private root is not in the system trust store).
  exec "bash tests/interop/ca_verify.sh"

task tlsConformance, "Certificate verification against a self-hosted PKI, all native clients (needs OpenSSL 3 + python3 + chronos)":
  # The self-hosted replacement for badssl.com (issue #481): one local server per
  # certificate defect (expired, not yet valid, wrong name, self-signed, untrusted
  # root, broken chains, ...), each with a verify-off control, on the sync,
  # asyncdispatch and chronos clients. No network, and it never edits a system trust
  # store. NAVI_OPENSSL names the openssl binary to use.
  exec "bash tests/interop/tls_conformance.sh"

task tlsSabotage, "Prove tlsConformance can fail: run it against copies of src with verification removed (slow)":
  # Each mutation is applied to a temporary copy of src/, and the suite must fail in
  # the cases that mutation should break; the unmutated copy must pass.
  exec "bash tests/interop/tls_sabotage.sh"

task highFd, "Readiness waits on descriptors above FD_SETSIZE, sync client (POSIX; needs openssl)":
  # ~1100 descriptors burned so navi's socket lands above 1024, then a request
  # with a read timeout armed: the wait must poll, not select (issue #429).
  exec "bash tests/interop/highfd.sh"

task tlsPinning, "In-memory CA bundle + SPKI pinning + verify callback + rejected-session eviction, all native clients (needs openssl)":
  # A server signed by a throwaway CA: navi must trust it via an in-memory
  # caBundle, honor a matching SPKI pin (reject a wrong one), and run the verify
  # callback (accept/reject, and even with chain verification disabled). Then
  # tls_reject_resume.nim, on all three native backends over TLS 1.2 and 1.3: a
  # session cached during the handshake of a peer navi then rejected must be
  # evicted, so the next connect to that origin is a full handshake (issue #440).
  exec "bash tests/interop/tls_pin.sh"

task tlsWriteClose, "A TLS write racing a close on the asyncdispatch client (needs openssl + python3)":
  # A TLS server that finishes the handshake and never reads, so a large SSL_write
  # parks on WANT_WRITE; closing the connection under it must raise rather than
  # write through the SSL that freeConn already freed (issue #421).
  exec "bash tests/interop/tls_write_close.sh"

task tlsReadDuringWrite, "The chronos TLS pump reads while its own write is in flight (needs openssl + python3 + chronos)":
  # A TLS server that greets the client and then stops reading, with a tiny
  # SO_RCVBUF so a 4 MiB write cannot drain: the greeting must still reach
  # `readSome` instead of parking behind the write lock (issue #444).
  exec "bash tests/interop/tls_read_during_write.sh"

task h2Mux, "Requests on shared h2 connections, both async clients (needs openssl + python3 + chronos)":
  # An answer that comes before the request body is out, `close` with requests left on
  # a connection that takes no new ones, and a WebSocket `close` that is cancelled.
  exec "bash tests/interop/h2_mux.sh"

task tlsTruncate, "Unclean TLS close vs a body delimited by the close, all native clients (needs openssl + python3)":
  # A TLS server that answers with an un-framed body and then cuts the connection
  # with a RST (and with a bare FIN) instead of a close_notify: navi must refuse
  # the short body rather than return it as a complete 200, while the clean
  # endings, a short Content-Length body and a keep-alive pair keep working
  # (issue #426).
  exec "bash tests/interop/tls_truncate.sh"

task tlsBudget, "Sync establishment + read budgets as single wall clocks (needs openssl + python3)":
  # Three python TLS servers: one that never answers the ClientHello (a bounded
  # handshake must end at the budget as navi's TimeoutError with the connect
  # wording), one that writes a bare TLS record header late in the read budget (the
  # read must not re-arm a second full window inside SSL_read), and a healthy one
  # as the control for the bounded and the unbounded handshake paths (issue #442).
  exec "bash tests/interop/tls_budget.sh"

task connectAbandon, "An abandoned connect must not re-race the address pool (needs python3)":
  # A deaf TCP listener on each loopback family on one port, so `localhost` is a
  # two-address Happy Eyeballs pool whose winner never answers the ClientHello.
  # When `connectMs` fires, exactly one connection may ever have reached the
  # listeners: the abandoned `establish` has to stop rather than drop that address
  # and re-race the rest behind the caller's back (issue #443).
  exec "bash tests/interop/connect_abandon.sh"

task socks, "SOCKS5 proxy tunnelling + user/pass auth, all native clients (needs python3)":
  # A local HTTP origin behind two SOCKS5 proxies (no-auth and user/pass): navi
  # must tunnel through, authenticate, and reject wrong credentials, on the sync,
  # asyncdispatch and chronos clients.
  exec "bash tests/interop/socks5.sh"

task httpConnect, "HTTP CONNECT proxy tunnelling, all native clients (needs openssl + python3)":
  # A TLS origin behind three CONNECT proxies: one that splits the 200 reply
  # across two TCP segments, one whose 200 reply exceeds a single read, and one
  # that answers 407. navi must tunnel through the first two and report the proxy
  # status line for the third, on the sync, asyncdispatch and chronos clients.
  exec "bash tests/interop/http_connect.sh"

task httpsProxy, "TLS to an https:// proxy, all native clients (needs openssl + python3)":
  # Proxies with a good and with every kind of bad certificate in front of TLS and
  # plain origins: navi must verify the proxy before it sends a byte, then the target
  # inside the tunnel, on the sync, asyncdispatch and chronos clients.
  exec "bash tests/interop/https_proxy.sh"

task unixSocket, "Unix domain socket transport, all native clients (POSIX; needs python3 + openssl)":
  # An AF_UNIX HTTP server that echoes the Host header: navi must dial the socket
  # path, send the URL host as Host, and reject an over-long path, on the sync,
  # asyncdispatch and chronos clients. Then (Linux) an AF_UNIX TLS server with an
  # untrusted cert: a failed handshake must not leak the fd, the SSL or the ctx.
  exec "bash tests/interop/unixsocket.sh"

task streaming, "File-streaming interop: http1/http2 x upload/download (needs nghttpd + openssl)":
  # Streams a 3 MiB file each way over each protocol and asserts the transfer used
  # that protocol and hash-matches the original. Mirrors the four CI checks.
  for proto in ["http1", "http2"]:
    for dir in ["upload", "download"]:
      exec "bash tests/interop/streaming.sh " & proto & " " & dir

task streamConcurrent, "Concurrent streaming interop: 50 simultaneous streamed uploads + downloads over the h2 mux (Docker)":
  # Fires N (default 50, set NAVI_CONCURRENT_N) simultaneous streamed downloads,
  # uploads, and a mixed batch over one h2 connection against a FastAPI server,
  # verifies every transfer by SHA-1, and asserts they multiplexed onto a single
  # connection. Requires Docker; exits non-zero on any mismatch.
  let compose = "docker compose -f tests/interop/streaming_concurrent/docker-compose.yml"
  try:
    exec compose & " up --build --abort-on-container-exit --exit-code-from client"
  finally:
    exec compose & " down"

task sse, "SSE reconnect interop: server drops mid-stream, client resumes via Last-Event-ID over the h2 mux (Docker)":
  # A FastAPI SSE server drops the connection after 3 events per request; the
  # navi/asyncdispatch client must reconnect and resume from Last-Event-ID to
  # receive all 10 events in order. One command, exits non-zero on any gap.
  let compose = "docker compose -f tests/interop/sse/docker-compose.yml"
  try:
    exec compose & " up --build --abort-on-container-exit --exit-code-from client"
  finally:
    exec compose & " down"

task servers, "Multi-server HTTP/2 interop: nginx, Caddy, h2o (needs Docker + openssl)":
  # Runs navi's h2 client (and chronos h1) against three unrelated server stacks.
  exec "bash tests/interop/servers.sh"

task httpbin, "httpbin functionality interop behind Caddy TLS+h2 (needs Docker + openssl)":
  # Local httpbin (never the public service): methods, bodies, auth, redirects,
  # decompression, cookies, streaming, exercised through navi.
  exec "bash tests/interop/httpbin.sh"

task live, "Live interop against real public servers/CDNs (network; nightly)":
  # Tolerates network noise/server rejections; fails only on a navi protocol bug.
  exec "nim c -r --path:src -d:ssl --hints:off tests/interop/live.nim"

proc runBench(workload: string) =
  # Build the bench image and run one workload, passing every NAVI_* knob through.
  # Mirrors runStress: the h3 image (ngtcp2/nghttp3/OpenSSL-3.5 client toolchain +
  # Caddy) is used when NAVI_PROTO is h3/all; h1/h2 use the light image. Each cell
  # prints a ranked throughput+latency table across navi's clients + the reference
  # clients. NB: nimble does not propagate a task's exit code (nim-lang/nimble#1802),
  # so a failed cell shows in the output but this exits 0 -- run the docker command
  # directly, or read the final "== <workload>: all cells ran ==" banner, for
  # CI-grade pass/fail. `--cap-add=NET_ADMIN` is added only for the netem regime.
  let proto = getEnv("NAVI_PROTO", "h2")
  let h3 = proto == "h3" or proto == "all"
  let dockerfile = if h3: "tests/bench/Dockerfile.h3" else: "tests/bench/Dockerfile"
  let image = if h3: "navi-bench-h3" else: "navi-bench"
  let netem = if getEnv("NAVI_NETEM", "0") == "1": "--cap-add=NET_ADMIN " else: ""
  exec "docker build -f " & dockerfile & " -t " & image & " ."
  exec "docker run --rm " & netem & "-e NAVI_WORKLOAD=" & workload &
       " -e NAVI_PROTO -e NAVI_CLIENT -e NAVI_LANGS -e NAVI_SERVER_COUNT" &
       " -e NAVI_THREADS -e NAVI_PROCS" &
       " -e NAVI_SECONDS -e NAVI_WARMUP_SECONDS -e NAVI_MODE -e NAVI_CLIENT_COUNT" &
       " -e NAVI_CONCURRENCY -e NAVI_REQ_COMPRESSION -e NAVI_RESP_COMPRESSION" &
       " -e NAVI_STREAM_BYTES -e NAVI_REPORT_SECONDS" &
       " -e NAVI_NETEM -e NAVI_NETEM_DELAY -e NAVI_NETEM_LOSS " & image

task benchRequests, "Bench: buffered request/response throughput + latency, cross-language":
  runBench("requests")
task benchWs, "Bench: WebSocket echo throughput + latency, cross-language":
  runBench("ws")
task benchSse, "Bench: SSE consume throughput + latency, cross-language":
  runBench("sse")
task benchStreamUpload, "Bench: stream upload throughput (MB/s) + latency, cross-language":
  runBench("streamUpload")
task benchStreamDownload, "Bench: stream download throughput (MB/s) + latency, cross-language":
  runBench("streamDownload")

task bench, "Bench smoke: all five workloads, short + small (cross-language comparison tables)":
  # Discoverability + a fast smoke. Defaults to 10s cells and a 64 MiB stream unless
  # overridden; set the NAVI_* knobs for a real benchmark, or run a single bench<Workload>.
  if not existsEnv("NAVI_SECONDS"): putEnv("NAVI_SECONDS", "10")
  if not existsEnv("NAVI_STREAM_BYTES"): putEnv("NAVI_STREAM_BYTES", "67108864")
  for w in ["requests", "ws", "sse", "streamUpload", "streamDownload"]:
    runBench(w)

task wsjs, "navi/js WebSocket runtime test (Node client vs a native server)":
  # Runs the navi/js WebSocket client under Node against a native echo server.
  exec "bash tests/interop/jsws.sh"

task jsCookieJar, "navi/js opt-in cookie jar runtime test (Node)":
  # Verifies the opt-in jar replays cookies across requests on Node/undici.
  exec "bash tests/interop/js_cookiejar.sh"

task jsMw, "navi/js included middleware runtime test (Node)":
  # mw.cache and mw.rateLimit on js, against a server that numbers its answers.
  exec "bash tests/interop/js_mw.sh"

task jsSink, "navi/js response-sink runtime test (Node)":
  # Verifies the gated response sink on js: chunked delivery, bool-stop truncation,
  # the void form, the delivery rule, and throw-on-non-2xx never calling the sink.
  exec "bash tests/interop/js_sink.sh"

task jsBytes, "navi/js binary body round-trip test (Node)":
  # Streams a 1 MiB multi-chunk body of every byte value through the js sink and
  # the pull stream handle and asserts byte-exactness, guarding the bulk
  # Uint8Array <-> Nim conversions (#412) that `nim check` cannot validate.
  exec "bash tests/interop/js_bytes.sh"

task jsWsCodec, "navi/proto/ws frame codec under Node (js is the 32-bit `int` target)":
  # proto/ws is not used by navi/js at runtime, but the sans-io codec must keep
  # building for js -- and js is navi's only target where `int` is 32 bits, so the
  # RFC 6455 frame-length guards (#285) are only really exercised here.
  exec "nim js --path:src --hints:off -o:tests/js_ws_codec.js tests/js_ws_codec.nim"
  exec "node tests/js_ws_codec.js"

task jsCore, "navi/core under Node (js is the 32-bit `int` target)":
  # What a server's numbers and dates do to the shared code where `int` has 32 bits.
  exec "nim js --path:src --hints:off -o:tests/js_core.js tests/js_core.nim"
  exec "node tests/js_core.js"

task jsUrl, "which URLs navi/js refuses, and the form of the others (Node)":
  exec "nim js --path:src --hints:off -o:tests/js_url.js tests/js_url.nim"
  exec "node tests/js_url.js"

task jsSseRetry, "navi/js SSE reconnect-delay runtime test (Node)":
  # Verifies the floor under the SSE reconnect delay and the empty-connect backoff
  # on js: a `retry: 0` server, and one that answers 200 and closes with no events,
  # must not spin the reconnect loop (#291).
  exec "bash tests/interop/js_sse_retry.sh"

task jsEnd, "navi/js end-of-stream runtime test (Node)":
  # After an error every read of a streamed body or an event stream raises it, and a
  # tripped token ends both.
  exec "bash tests/interop/js_end.sh"

task jsHostile, "navi/js against a server that does its worst (Node)":
  # Broken, endless and missing bodies, silence, redirects, digest: every failure is an
  # error of the documented type, in time.
  exec "bash tests/interop/js_hostile.sh"

task jsPolicy, "navi/js deadline and retry policy runtime test (Node)":
  # `timeouts.total` spans the retries and the middleware of a call, `timeouts.attempt`
  # bounds a stream, `retry.noReplay` sends once, and a retry sends the current cookies.
  exec "bash tests/interop/js_policy.sh"

task jsReplay, "navi/js keep-alive race replay + fetch error cause runtime test (Node)":
  # A request whose socket drops before any response is replayed when safe (GET, or a
  # POST with an Idempotency-Key), an unkeyed POST surfaces KeepAliveRaceError, and
  # every fetch/body-read error carries undici's `err.cause`.
  exec "bash tests/interop/js_replay.sh"

task demoWssBrowser, "Browser wss demo: mkcert cert + wss server + page (needs mkcert, python3)":
  # Generates a browser-trusted cert (mkcert), serves the navi/js page over a
  # wss echo server, and prints the URL to open.
  exec "bash examples/websocket/wss_browser.sh"

task demoWssSync, "wss echo round trip on the sync client (navi)":
  # Builds and starts the wss echo server, runs the sync client, cleans up.
  exec "bash examples/websocket/wss_demo.sh sync"

task demoWssAsync, "wss echo round trip on the asyncdispatch client (navi/asyncdispatch)":
  exec "bash examples/websocket/wss_demo.sh asyncdispatch"

task demoWssChronos, "wss echo round trip on the chronos client (needs the chronos package)":
  exec "bash examples/websocket/wss_demo.sh chronos"

task demoWs, "Run the WebSocket demos for every client + browser page (Docker)":
  # Builds and runs one container: the native clients print their round trip,
  # then a page for the navi/js client is served at http://localhost:8000/.
  let compose = "docker compose -f demos/websocket/docker-compose.yml"
  try:
    exec compose & " up --build"
  finally:
    exec compose & " down"

task mtls, "Run the mutual-TLS (client certificate) interop test (needs openssl)":
  # Starts an OpenSSL server that requires a client certificate and runs navi's
  # mTLS test against it. Also tls_clear_secrets.nim, on all three native
  # backends: every request is made AFTER `clearTlsSecrets` has wiped the
  # credential, so a server that mandates a client certificate proves the
  # eagerly built TLS contexts keep mTLS working (issue #438).
  exec "bash tests/interop/mtls.sh"

task chronosCafile, "chronos custom-CA (caFile) interop test (needs openssl + chronos)":
  # Starts an OpenSSL HTTPS server with a cert signed by a throwaway CA and
  # checks that navi/chronos verifies it against TlsConfig.caFile.
  exec "bash tests/interop/chronos_cafile.sh"

task demoHello, "Run the hello demo (navi/js client + FastAPI server via Docker)":
  # Builds and runs both containers, stops when the client finishes, and cleans
  # up afterwards. Requires Docker.
  let compose = "docker compose -f demos/hello/docker-compose.yml"
  try:
    exec compose & " up --build --abort-on-container-exit --exit-code-from client"
  finally:
    exec compose & " down"

task exampleUpload, "Streaming file-upload example (self-contained; verifies the round-trip)":
  # Streams a file as a chunked request body to a local echo server and asserts the
  # echoed bytes hash-match the original. No network; generates a temp file.
  exec "nim c -r --hints:off examples/streaming/upload_file.nim"

task exampleDownload, "Streaming file-download example (self-contained; verifies the round-trip)":
  # Streams a response body to disk from a local server and asserts the downloaded
  # file hash-matches the original. No network.
  exec "nim c -r --hints:off examples/streaming/download_file.nim"

task demoStreaming, "Streaming upload+download demo: navi/asyncdispatch vs a FastAPI HTTP/2 server (Docker)":
  # Builds a FastAPI server (Hypercorn, TLS + h2) and a navi/asyncdispatch client
  # that streams an upload and a download and asserts each SHA-1 matches. Requires
  # Docker; exits non-zero if a transfer is corrupted.
  let compose = "docker compose -f demos/streaming/docker-compose.yml"
  try:
    exec compose & " up --build --abort-on-container-exit --exit-code-from client"
  finally:
    exec compose & " down"

task demoSse, "Server-Sent Events demo: navi/asyncdispatch reconnects through a mid-stream drop (Docker)":
  # A FastAPI SSE server streams tick events over h2 and drops once midway; the
  # navi client reconnects transparently (Last-Event-ID) and receives all ticks in
  # order. Requires Docker; exits non-zero if a tick is missing.
  let compose = "docker compose -f demos/sse/docker-compose.yml"
  try:
    exec compose & " up --build --abort-on-container-exit --exit-code-from client"
  finally:
    exec compose & " down"
