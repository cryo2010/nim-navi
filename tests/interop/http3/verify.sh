#!/usr/bin/env bash
# Certificate verification on the HTTP/3 leg (#481): origins that each have one defect
# in their certificate, on the sync, asyncdispatch and chronos clients. Called by
# run.sh inside the toolchain image; also runs on its own there:
#   docker run --rm --entrypoint bash navi-h3 tests/interop/http3/verify.sh
# verify_sabotage.sh checks that it fails when verification is broken. NAVI_H3V_NIMFLAGS
# adds compiler flags: run.sh repeats the suite with the sanitizers on. NAVI_H3V_BACKENDS
# limits it to some of "sync async chronos".
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
unset SSL_CERT_FILE SSL_CERT_DIR   # each step below states the store it runs with

umask 077
WORK="$(mktemp -d)"
SERVER_PID=""
CADDY_PID=""
cleanup() {
  [ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || true
  [ -z "$CADDY_PID" ] || kill "$CADDY_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

die() { echo "h3 verify: $*" >&2; exit 1; }

# `make install_sw` installs no openssl.cnf; nothing here needs one.
ossl() { OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" "$@" 2>>"$WORK/openssl.log"; }
day() { date -u -d "$1 days" +%Y%m%d%H%M%SZ; }

# cert <name> <issuer, or "self"> <not before, days> <not after, days> <extension>...
cert() {
  local name=$1 issuer=$2 from to
  from=$(day "$3"); to=$(day "$4")
  shift 4
  printf '%s\n' "$@" >"$WORK/$name.ext"
  local signer=(-signkey "$WORK/$name.key")
  [ "$issuer" = self ] || signer=(-CA "$WORK/$issuer.pem" -CAkey "$WORK/$issuer.key")
  { ossl req -new -newkey rsa:2048 -nodes -keyout "$WORK/$name.key" \
      -subj "/CN=navi h3 $name" -out "$WORK/$name.csr" \
    && ossl x509 -req -in "$WORK/$name.csr" "${signer[@]}" -out "$WORK/$name.pem" \
      -not_before "$from" -not_after "$to" -extfile "$WORK/$name.ext"; } \
    || { cat "$WORK/openssl.log" >&2; die "could not generate the $name certificate"; }
}

CA=("basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign")
NOTCA=("basicConstraints=critical,CA:FALSE" "keyUsage=critical,keyCertSign,cRLSign")
LEAF=("basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature"
      "extendedKeyUsage=serverAuth")
HERE="subjectAltName=DNS:localhost"

cert root         self      -90 90 "${CA[@]}"
cert inter        root      -90 90 "${CA[@]}"
cert otherroot    self      -90 90 "${CA[@]}"
cert notca        root      -90 90 "${NOTCA[@]}"
cert valid        inter     -1  30 "${LEAF[@]}" "$HERE"
cert expired      inter     -60 -30 "${LEAF[@]}" "$HERE"
cert notyetvalid  inter     30  60 "${LEAF[@]}" "$HERE"
cert wrongname    inter     -1  30 "${LEAF[@]}" "subjectAltName=DNS:wrong.test"
cert wrongip      inter     -1  30 "${LEAF[@]}" "$HERE,IP:127.0.0.2"
cert validip6     inter     -1  30 "${LEAF[@]}" "$HERE,IP:::1"
cert wrongip6     inter     -1  30 "${LEAF[@]}" "$HERE,IP:127.0.0.1,IP:::2"
cert nointer      inter     -1  30 "${LEAF[@]}" "$HERE"
cert noncaissuer  notca     -1  30 "${LEAF[@]}" "$HERE"
cert untrusted    otherroot -1  30 "${LEAF[@]}" "$HERE"
cert selfsigned   self      -1  30 "${LEAF[@]}" "$HERE"
cert nocert       inter     -1  30 "${LEAF[@]}" "$HERE"
cert mtls         inter     -1  30 "${LEAF[@]}" "$HERE"
cert mtlsexpired  inter     -60 -30 "${LEAF[@]}" "$HERE"
cert client       inter     -1  30 "basicConstraints=critical,CA:FALSE" \
  "extendedKeyUsage=clientAuth"

# The matrix: <case> <host the client asks for> <port> <X509 code> <TLS alert the origin
# must be sent> <certificates sent after the leaf>. The alerts (RFC 8446 6.2):
# 42 bad_certificate, 45 certificate_expired, 48 unknown_ca. The origins listen on 127.0.0.1, and on ::1 for the IPv6 literals:
# without IPv6 loopback they do not start and the suite fails, rather than skip. The
# untrusted origin sends its root, which gives it a code of its own (19) where a chain
# that merely stops short gets 20.
SPECS=()
CASES=0
add_case() {
  local name=$1 host=$2 port=$3 code=$4 alert=$5 pem out codes
  shift 5
  : >"$WORK/$name.rest"
  for pem in "$@"; do cat "$WORK/$pem.pem" >>"$WORK/$name.rest"; done
  cat "$WORK/$name.pem" "$WORK/$name.rest" >"$WORK/$name.chain"
  # Preflight: the openssl CLI finds that defect in the chain and no other. Without
  # -purpose, which reports CA:FALSE on an issuer a second time under another code.
  local args=(-no-CAfile -no-CApath -no-CAstore -trusted "$WORK/root.pem")
  case $host in
    localhost) args+=(-verify_hostname "$host") ;;
    *) args+=(-verify_ip "$host") ;;
  esac
  [ $# -eq 0 ] || args+=(-untrusted "$WORK/$name.rest")
  if out=$(OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" verify "${args[@]}" \
      "$WORK/$name.pem" 2>&1); then
    codes=0
  else
    codes=$(sed -n 's/^error \([0-9]*\) at .*/\1/p' <<<"$out" | sort -u | paste -sd, -)
  fi
  [ "$codes" = "$code" ] || die "the $name chain is not the test it claims to be:" \
    "expected X509 code $code, openssl verify said: $out"
  echo "$name $host $port $code $alert" >>"$WORK/cases"
  SPECS+=("$name=${host/localhost/127.0.0.1}=$port=$WORK/$name.chain=$WORK/$name.key")
  CASES=$((CASES + 1))
}
add_case valid        localhost 4450 0  0  inter
add_case expired      localhost 4451 10 45 inter
add_case notyetvalid  localhost 4452 9  45 inter
add_case wrongname    localhost 4453 62 42 inter
add_case nointer      localhost 4454 20 48
add_case noncaissuer  localhost 4455 79 48 notca
add_case untrusted    localhost 4456 19 48 otherroot
add_case selfsigned   localhost 4457 18 48
add_case wrongip      127.0.0.1 4458 64 42 inter
add_case validip6     ::1       4459 0  0  inter
add_case wrongip6     ::1       4462 64 42 inter
echo "h3 verify: $CASES chains generated and preflighted"

# Origins outside the matrix (their X509 code is -1): <case> <address> <port> <leaf>
# <key> [quirks of verify_server.py, joined by "+"].
add_origin() {
  echo "$1 $2 $3 -1 0" >>"$WORK/cases"
  cat "$WORK/$4.pem" "$WORK/inter.pem" >"$WORK/$1.chain"
  SPECS+=("$1${6:++$6}=$2=$3=$WORK/$1.chain=$WORK/$5.key")
}
add_origin nocert       127.0.0.1 4465 nocert nocert nocert
add_origin badsig       127.0.0.1 4466 valid expired   # not this certificate's key
add_origin mtls         127.0.0.1 4470 mtls mtls mtls
add_origin mtls-expired 127.0.0.1 4471 mtlsexpired mtlsexpired mtls
add_origin mute         127.0.0.1 4472 valid valid slow+mute
add_origin ws-reset     127.0.0.1 4473 valid valid reset
add_origin ws-hangup    127.0.0.1 4474 valid valid hangup
add_origin full         127.0.0.1 4475 valid valid slow+full
# One port for the host whose addresses differ; verify_test.nim adds the dead ones.
add_origin addr-expired 127.0.0.2 4467 expired expired
add_origin addr-valid   127.0.0.3 4467 valid valid
add_origin addr-slow    127.0.0.4 4467 valid valid slow
add_origin addr-valid6  ::1       4467 valid valid
add_origin only-v6      ::1       4468 valid valid
add_origin only-v4      127.0.0.1 4469 valid valid

# wait_for <what> <pid> <log> <command...>: until the command succeeds, or die.
wait_for() {
  local what=$1 pid=$2 log=$3
  shift 3
  for _ in $(seq 1 300); do
    if "$@" 2>/dev/null; then return 0; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  cat "$log" >&2
  die "$what failed to start"
}
port_open() { (: <"/dev/tcp/127.0.0.1/$1"); }

: >"$WORK/origin.log"
python3 "$DIR/verify_server.py" "$WORK/origin.log" "${SPECS[@]}" \
  >"$WORK/server.out" 2>&1 &
SERVER_PID=$!
wait_for "the QUIC origins" "$SERVER_PID" "$WORK/server.out" \
  grep -q listening "$WORK/server.out"

H3V_CHAIN="$WORK/valid.chain" H3V_KEY="$WORK/valid.key" \
H3V_VALID_PORT=4450 H3V_EXPIRED_PORT=4451 H3V_V6_PORT=4468 H3V_V4_PORT=4469 \
H3V_SILENT_PORT=4476 H3V_MUTE_PORT=4472 \
  caddy run --config "$DIR/verify.Caddyfile" --adapter caddyfile \
  >"$WORK/caddy.out" 2>&1 &
CADDY_PID=$!
for port in 4460 4461 4463 4464 4478 4479; do
  wait_for "the h2 origins" "$CADDY_PID" "$WORK/caddy.out" port_open "$port"
done

export NAVI_H3V_CASES="$WORK/cases" NAVI_H3V_LOG="$WORK/origin.log"
export NAVI_H3V_CLIENT="$WORK/client"    # .pem and .key: the client's own credential
# The pin of the h2 origins' certificate, which the expired h3 origin does not have.
NAVI_H3V_PIN=$(ossl x509 -in "$WORK/valid.pem" -pubkey -noout \
  | ossl pkey -pubin -outform der | ossl dgst -sha256 -binary | ossl base64)
export NAVI_H3V_PIN
FAILED=0
# probe <caFile name or ""> <args...>: one process, so a step that changes the default
# store through SSL_CERT_FILE is not answered from an SSL_CTX cached by another. stderr
# joins the pipe so that it cannot land in the middle of a line verify_sabotage.sh reads.
probe() {
  local ca=$1
  shift
  NAVI_H3V_CA="${ca:+$WORK/$ca.pem}" timeout 180 "$WORK/$PROBE" "$@" 2>&1 \
    | tee -a "$WORK/results" || FAILED=1
}

PROBES=${NAVI_H3V_BACKENDS:-sync async chronos}
PIDS=()
for PROBE in $PROBES; do
  case $PROBE in
    sync) define=() ;;
    async) define=(-d:useAsync) ;;
    chronos) define=(-d:useChronos) ;;
  esac
  nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 "${define[@]}" \
    ${NAVI_H3V_NIMFLAGS:-} \
    --nimcache:"$WORK/cache-$PROBE" -o:"$WORK/$PROBE" "$DIR/verify_test.nim" &
  PIDS+=($!)
done
for pid in "${PIDS[@]}"; do wait "$pid" || die "a probe did not compile"; done

for PROBE in $PROBES; do
  echo ">>> h3 certificate verification: $PROBE"
  probe root matrix
  # The default store, which on this leg honours SSL_CERT_FILE: the same origin is
  # accepted when the store holds its root and refused when it holds another root or
  # nothing at all.
  SSL_CERT_FILE="$WORK/root.pem" probe "" store valid ok
  SSL_CERT_FILE="$WORK/otherroot.pem" probe "" store valid 20
  probe "" store valid 20
  # caFile replaces the default store rather than adding to it.
  SSL_CERT_FILE="$WORK/root.pem" probe otherroot store valid 20
  probe root addresses
  # Nim 2.2.10 never frees an exception that an async proc catches after an await
  # (nim-lang/Nim#23615, fixed in 2.2.12), as falling back to h2 and `close` do: no leak detection for these.
  leaks=
  if [ "$PROBE" = async ]; then leaks=:detect_leaks=0; fi
  ASAN_OPTIONS="${ASAN_OPTIONS:-}$leaks" probe root fallback \
    https://localhost:4460/ https://localhost:4461/ \
    https://localhost:4463/ https://localhost:4464/ https://localhost:4478/ \
    https://localhost:4479/
  ASAN_OPTIONS="${ASAN_OPTIONS:-}$leaks" probe root close \
    https://localhost:4461/ https://localhost:4478/
  if [ "$PROBE" = sync ]; then probe root websocket; fi
done

[ "$FAILED" -eq 0 ] || die "FAILED, see the FAIL lines above"
# A probe that quietly ran less than it should must not pass. Each backend: 11 cases with
# verification off and on, 7 other refusals, 4 with a client certificate, 4 trust-store
# steps, 29 steps with several addresses or a failing socket, 6 fallback steps and 3 with
# a closed client. Sync also: the cap on addresses, 6 timeouts, 3 WebSockets. The others:
# giving up early twice, and 5 connects under way when the client closes.
EXPECTED=0
for PROBE in $PROBES; do
  EXPECTED=$((EXPECTED + 11 * 2 + 7 + 4 + 4 + 29 + 6 + 3))
  if [ "$PROBE" = sync ]; then more=$((1 + 6 + 3)); else more=$((2 + 5)); fi
  EXPECTED=$((EXPECTED + more))
done
RAN=$(sed -n 's/^checks=//p' "$WORK/results" | awk '{ n += $1 } END { print n + 0 }')
[ "$RAN" -eq "$EXPECTED" ] || die "$RAN checks ran, expected $EXPECTED"
echo "NAVI HTTP/3 VERIFY OK ($RAN checks)"
