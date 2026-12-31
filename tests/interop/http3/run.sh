#!/usr/bin/env bash
# Entrypoint for the tests/interop/http3 image. Starts Caddy as a local h3 origin
# and runs navi's HTTP/3 GET test (backend/quic -> h3client.c: ngtcp2 + nghttp3 +
# OpenSSL 3.5 QUIC), asserting a real h3 response from the origin.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
WORK=/work
mkdir -p "$WORK"
# The memory of a thread is to go when the thread ends, as it may elsewhere: glibc keeps some
# stacks, with the heap that Nim has there, which hides a block that is freed too late.
export GLIBC_TUNABLES=glibc.pthread.stack_cache_size=0

# Self-signed cert for Caddy (SAN localhost/127.0.0.1). OPENSSL_CONF=/dev/null
# because `make install_sw` does not install openssl.cnf (none is needed here).
OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  >/dev/null 2>&1

# A large, compressible body for the /big route (shared with the test via BIG).
export BIG
BIG=$(printf 'navi%.0s' $(seq 1 250))   # 1000 bytes, gzips well

# The /sse route's body: two events, framed exactly as text/event-stream requires
# (blank line terminates an event). Real newlines, inlined into the Caddyfile's
# quoted token by its {$SSE_BODY} substitution; a Caddyfile quoted string may span
# lines, so the bytes arrive verbatim.
export SSE_BODY
SSE_BODY=$': hello\n\ndata: one\nid: 1\n\ndata: two\nid: 2\n\n'

# Start the h3 origin (h3 on UDP 4433). Fatal if it fails: the test dials it.
caddy start --config "$DIR/Caddyfile" --adapter caddyfile >/tmp/caddy.log 2>&1 \
  || { echo "caddy failed to start"; cat /tmp/caddy.log; exit 1; }
echo "caddy: h3 origin up on udp/4433"
sleep 1

echo ">>> building and running the navi HTTP/3 GET test"
export NAVI_H3_CA="$WORK/cert.pem"   # the origin's CA, for the verified GET case
# The origin leaf's SPKI pin, in the canonical HPKP form (base64 SHA-256 of the
# SubjectPublicKeyInfo). Derived with the openssl CLI so the pin tests check navi's
# own derivation against the standard recipe rather than against itself.
NAVI_H3_PIN=$(OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" x509 -in "$WORK/cert.pem" -pubkey -noout \
  | OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" pkey -pubin -outform der \
  | OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" dgst -sha256 -binary \
  | OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" base64)
export NAVI_H3_PIN
echo "origin SPKI pin: $NAVI_H3_PIN"
nim c --hints:off --path:"$ROOT/src" -d:naviHttp3 -o:/tmp/h3get_test "$DIR/h3get_test.nim"
/tmp/h3get_test

echo ">>> building and running the h3 SPKI pin / verifyCallback test (sync client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/pin_test "$DIR/pin_test.nim"
/tmp/pin_test

echo ">>> building and running the h3 SPKI pin test (asyncdispatch client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/pin_async_test "$DIR/pin_async_test.nim"
/tmp/pin_async_test

echo ">>> building and running the h3 SPKI pin test (chronos client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/pin_chronos_test "$DIR/pin_chronos_test.nim"
/tmp/pin_chronos_test

echo ">>> building and running the h3 IP-literal origin test (sync client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/iphost_test "$DIR/iphost_test.nim"
/tmp/iphost_test

echo ">>> building and running the h3 IP-literal origin test (asyncdispatch client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/iphost_async_test "$DIR/iphost_async_test.nim"
/tmp/iphost_async_test

echo ">>> building and running the h3 IP-literal origin test (chronos client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/iphost_chronos_test "$DIR/iphost_chronos_test.nim"
/tmp/iphost_chronos_test

echo ">>> building and running the h3 test of a name server that does not answer (#510)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/dns_test "$DIR/dns_test.nim"
/tmp/dns_test

echo ">>> building and running the h3 test of a failed connect that many share (#618)"
for client in "" -d:naviChronos; do
  nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 $client \
    -o:/tmp/connect_error_test "$DIR/connect_error_test.nim"
  /tmp/connect_error_test
done

echo ">>> building and running the h3 ALPN gate test (#445)"
# The peer this probe needs is a QUIC listener that completes the handshake and then
# selects no ALPN protocol at all. Caddy cannot play that part (it always selects h3)
# and OpenSSL's own QUIC server is the compliant side of the exchange, so the listener
# is aioquic with no `alpn_protocols` configured, on udp/4434 with the origin's cert.
python3 "$DIR/noalpn_server.py" "$WORK/cert.pem" "$WORK/key.pem" 4434 \
  >/tmp/noalpn.log 2>&1 &
NOALPN_PID=$!
trap 'kill "$NOALPN_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  if grep -q listening /tmp/noalpn.log; then break; fi
  sleep 0.1
done
if ! grep -q listening /tmp/noalpn.log; then
  echo "the no-ALPN QUIC listener failed to start"; cat /tmp/noalpn.log; exit 1
fi
echo "aioquic: no-ALPN QUIC listener up on udp/4434"
export NAVI_H3_NOALPN_LOG=/tmp/noalpn.log   # the probe reads the close code back off it
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/alpn_test "$DIR/alpn_test.nim"
/tmp/alpn_test

# The async and chronos openers drive the handshake with their own loops and tear the
# connection down from their own except arms, so each needs its own leg: only the C
# check is shared, and what makes the refusal useful is the pre-submit classification
# every opener has to get right. They reuse the listener above (still running).
echo ">>> ... and the same gate on the asyncdispatch opener"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/alpn_async_test "$DIR/alpn_async_test.nim"
/tmp/alpn_async_test

echo ">>> ... and the same gate on the chronos opener"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/alpn_chronos_test "$DIR/alpn_chronos_test.nim"
/tmp/alpn_chronos_test

kill "$NOALPN_PID" 2>/dev/null || true
trap - EXIT

echo ">>> building and running the h3 certificate verification suite (#481, all three clients)"
bash "$DIR/verify.sh"

echo ">>> building and running the transparent h3 dispatch test (sync client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/dispatch_test "$DIR/dispatch_test.nim"
/tmp/dispatch_test

echo ">>> building and running the transparent h3 dispatch test (asyncdispatch client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/dispatch_async_test "$DIR/dispatch_async_test.nim"
/tmp/dispatch_async_test

echo ">>> building and running the transparent h3 dispatch test (chronos client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/dispatch_chronos_test "$DIR/dispatch_chronos_test.nim"
/tmp/dispatch_chronos_test

echo ">>> building and running the h3 request-trailers test (sync client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/trailers_test "$DIR/trailers_test.nim"
/tmp/trailers_test

echo ">>> building and running the h3 request-trailers test (asyncdispatch client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/trailers_async_test "$DIR/trailers_async_test.nim"
/tmp/trailers_async_test

echo ">>> building and running the h3 multiplexing test (concurrent streams)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/dispatch_mux_test "$DIR/dispatch_mux_test.nim"
/tmp/dispatch_mux_test

echo ">>> building and running the h3 streaming test (stream()/each over h3)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/stream_async_test "$DIR/stream_async_test.nim"
/tmp/stream_async_test

echo ">>> building and running the h3 streaming test (chronos backend)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/stream_chronos_test "$DIR/stream_chronos_test.nim"
/tmp/stream_chronos_test

# A request body sent while the response is read (`stream()` with a body): the unit
# suite's own duplex spec, pointed at an aioquic origin with the same routes.
python3 "$DIR/duplex_server.py" "$WORK/cert.pem" "$WORK/key.pem" 4435 \
  >/tmp/duplex.log 2>&1 &
DUPLEX_PID=$!
trap 'kill "$DUPLEX_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  if grep -q listening /tmp/duplex.log; then break; fi
  sleep 0.1
done
if ! grep -q listening /tmp/duplex.log; then
  echo "the duplex h3 origin failed to start"; cat /tmp/duplex.log; exit 1
fi
for client in test_duplex test_duplex_async test_duplex_chronos; do
  echo ">>> building and running the h3 duplex upload test ($client)"
  nim c --hints:off --path:"$ROOT/src" -d:naviHttp3 -o:"/tmp/$client" "$ROOT/tests/$client.nim"
  NAVI_DUPLEX_H3=https://127.0.0.1:4435 "/tmp/$client"
done
echo ">>> ... and under ASan + UBSan (sync client, then the asyncdispatch one)"
for client in test_duplex test_duplex_async; do
  nim c --hints:off --path:"$ROOT/src" -d:naviHttp3 -d:useMalloc \
    --passC:"-fsanitize=address,undefined -fno-omit-frame-pointer" \
    --passL:"-fsanitize=address,undefined" -o:"/tmp/${client}_asan" "$ROOT/tests/$client.nim"
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:print_stacktrace=1 \
  UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:suppressions="$ROOT/tests/leakcheck/navi.ubsan.supp" \
  NAVI_DUPLEX_H3=https://127.0.0.1:4435 "/tmp/${client}_asan"
done
for client in sync async chronos; do
  echo ">>> building and running the test of a server that closes behind its last words ($client)"
  nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -d:client=$client \
    -o:"/tmp/last_words_$client" "$DIR/last_words.nim"
  NAVI_DUPLEX_H3=https://127.0.0.1:4435 "/tmp/last_words_$client"
done
NAVI_DUPLEX_H3=https://127.0.0.1:4435 /tmp/last_words_sync gone   # (stops the origin)
kill "$DUPLEX_PID" 2>/dev/null || true
trap - EXIT

# What navi makes of a response body (codings, limits, closed handles, event streams): the
# unit suite's streamed spec, against an aioquic origin that answers the same paths.
python3 "$DIR/streamed_server.py" "$WORK/cert.pem" "$WORK/key.pem" 4439 \
  >/tmp/streamed.log 2>&1 &
STREAMED_PID=$!
trap 'kill "$STREAMED_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  if grep -q listening /tmp/streamed.log; then break; fi
  sleep 0.1
done
if ! grep -q listening /tmp/streamed.log; then
  echo "the streamed h3 origin failed to start"; cat /tmp/streamed.log; exit 1
fi
for client in test_streamed test_streamed_async test_streamed_chronos; do
  echo ">>> building and running the h3 streamed-response test ($client)"
  nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:"/tmp/$client" "$ROOT/tests/$client.nim"
  NAVI_STREAMED_H3=https://127.0.0.1:4439 "/tmp/$client"
done
kill "$STREAMED_PID" 2>/dev/null || true
trap - EXIT

echo ">>> building and running the SSE-over-h3 test (#466, sync client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/sse_test "$DIR/sse_test.nim"
/tmp/sse_test

echo ">>> building and running the SSE-over-h3 test (#466, asyncdispatch client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/sse_async_test "$DIR/sse_async_test.nim"
/tmp/sse_async_test

echo ">>> building and running the SSE-over-h3 test (#466, chronos client)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/sse_chronos_test "$DIR/sse_chronos_test.nim"
/tmp/sse_chronos_test

echo ">>> building and running the h3 give-up test (asyncdispatch and chronos)"
export NAVI_H3_SILENT_LOG=/tmp/silent.log
python3 "$DIR/silent_origin.py" 4437 >"$NAVI_H3_SILENT_LOG" 2>&1 &
SILENT_PID=$!
trap 'kill "$SILENT_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
  if grep -q listening "$NAVI_H3_SILENT_LOG"; then break; fi
  sleep 0.1
done
for client in Async Chronos; do
  nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -d:"naviGiveUp$client" \
    -o:"/tmp/giveup_test_$client" "$DIR/giveup_test.nim"
  "/tmp/giveup_test_$client"
done
kill "$SILENT_PID" 2>/dev/null || true

echo ">>> building and running the h3 handles test (all three clients, orc and arc)"
export NAVI_H3_HANDLES_PORT=4438 NAVI_H3_HANDLES_LOG=/tmp/handles.log
python3 "$DIR/handles_origin.py" "$NAVI_H3_HANDLES_PORT" "$WORK/cert.pem" "$WORK/key.pem" \
  >"$NAVI_H3_HANDLES_LOG" 2>&1 &
HANDLES_PID=$!
trap 'kill "$HANDLES_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  if grep -q listening "$NAVI_H3_HANDLES_LOG"; then break; fi
  sleep 0.1
done
for client in useSync useAsync useChronos; do
  for mm in orc arc; do
    nim c --hints:off --mm:$mm --path:"$ROOT/src" -d:ssl -d:naviHttp3 "-d:$client" \
      -o:"/tmp/handles_test_${client}_$mm" "$DIR/handles_test.nim"
    "/tmp/handles_test_${client}_$mm"
  done
  # What a late close touches must still be there. No leak detection: std/asyncdispatch
  # loses some memory for each exception (see verify.sh).
  nim c --hints:off --mm:orc -d:useMalloc --path:"$ROOT/src" -d:ssl -d:naviHttp3 \
    "-d:$client" --passC:-fsanitize=address --passL:-fsanitize=address \
    -o:"/tmp/handles_test_${client}_asan" "$DIR/handles_test.nim"
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 "/tmp/handles_test_${client}_asan"
done
kill "$HANDLES_PID" 2>/dev/null || true
trap - EXIT
for flags in --mm:orc --mm:arc "-d:useMalloc --passC:-fsanitize=address --passL:-fsanitize=address"; do
  echo ">>> building and running the h3 hostile server test (all three clients, $flags)"
  NAVI_H3V_NIMFLAGS="$flags" NAVI_H3_HANDLES_PORT=4500 bash "$DIR/hostile.sh"
done

echo ">>> building and running the proxy-keeps-h3-off test (#483, all three clients)"
MODE=split python3 "$ROOT/tests/interop/http_connect_proxy.py" 4436 >/tmp/h3proxy.log 2>&1 &
H3PROXY_PID=$!
trap 'kill "$H3PROXY_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  if grep -qx ready /tmp/h3proxy.log; then break; fi
  sleep 0.1
done
export NAVI_H3_PROXY=http://127.0.0.1:4436
for client in useSync useAsync useChronos; do
  nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 "-d:$client" \
    -o:"/tmp/proxy_test_$client" "$DIR/proxy_test.nim"
  "/tmp/proxy_test_$client"
done
kill "$H3PROXY_PID" 2>/dev/null || true
trap - EXIT

echo ">>> building and running the h3 SSL_CTX cache test (sharing, release, bound)"
# A PKCS#12 client credential for the benchmark below: decoding one is the slowest
# part of building the context, which is what #454 stopped doing per connection.
if OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" pkcs12 -export -out "$WORK/client.p12" \
     -inkey "$WORK/key.pem" -in "$WORK/cert.pem" -passout pass:navi >/dev/null 2>&1; then
  export NAVI_H3_P12="$WORK/client.p12" NAVI_H3_P12_PASS=navi
else
  echo "note: could not build a PKCS#12 bundle; benchmarking without a credential"
fi
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/ctxcache_test "$DIR/ctxcache_test.nim"
/tmp/ctxcache_test
echo ">>> ... and again with the cache off (NAVI_H3_CTX_CACHE=0), the before picture"
NAVI_H3_CTX_CACHE=0 /tmp/ctxcache_test

echo ">>> building and running the h3 leak check (fd + heap growth)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -o:/tmp/leak_test "$DIR/leak_test.nim"
/tmp/leak_test

echo ">>> building and running the h3 sanitizer check (ASan + UBSan)"
nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 -d:useMalloc \
  --passC:"-fsanitize=address,undefined -fno-omit-frame-pointer" \
  --passL:"-fsanitize=address,undefined" -o:/tmp/leak_asan "$DIR/leak_test.nim"
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:print_stacktrace=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:suppressions="$ROOT/tests/leakcheck/navi.ubsan.supp"
/tmp/leak_asan

echo ">>> ... and the certificate verification suite, whose refused, dead and abandoned"
echo ">>> connection attempts are the ones torn down half way, with leak detection"
export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:print_stacktrace=1
NAVI_H3V_NIMFLAGS="-d:useMalloc --passC:-fsanitize=address,undefined \
  --passC:-fno-omit-frame-pointer --passL:-fsanitize=address,undefined" \
  bash "$DIR/verify.sh"
