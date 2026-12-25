#!/usr/bin/env bash
# Certificate verification on the HTTP/3 leg (#481): origins that each have one defect
# in their certificate, on the sync, asyncdispatch and chronos clients. Called by
# run.sh inside the toolchain image; also runs on its own there:
#   docker run --rm --entrypoint bash navi-h3 tests/interop/http3/verify.sh
# To check that it fails when verification is broken, run it from a modified copy of the
# whole tree: the repository's nim.cfg puts its own src/ ahead of any --path given here.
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
cert nointer      inter     -1  30 "${LEAF[@]}" "$HERE"
cert noncaissuer  notca     -1  30 "${LEAF[@]}" "$HERE"
cert untrusted    otherroot -1  30 "${LEAF[@]}" "$HERE"
cert selfsigned   self      -1  30 "${LEAF[@]}" "$HERE"

# The matrix: <case> <port> <X509 code> <certificates sent after the leaf>. The
# untrusted origin sends its root, which gives it a code of its own (19) where a chain
# that merely stops short gets 20.
SPECS=()
CASES=0
add_case() {
  local name=$1 port=$2 code=$3 pem out codes
  shift 3
  : >"$WORK/$name.rest"
  for pem in "$@"; do cat "$WORK/$pem.pem" >>"$WORK/$name.rest"; done
  cat "$WORK/$name.pem" "$WORK/$name.rest" >"$WORK/$name.chain"
  # Preflight: the openssl CLI finds that defect in the chain and no other. Without
  # -purpose, which reports CA:FALSE on an issuer a second time under another code.
  local args=(-no-CAfile -no-CApath -no-CAstore -trusted "$WORK/root.pem"
    -verify_hostname localhost)
  [ $# -eq 0 ] || args+=(-untrusted "$WORK/$name.rest")
  if out=$(OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" verify "${args[@]}" \
      "$WORK/$name.pem" 2>&1); then
    codes=0
  else
    codes=$(sed -n 's/^error \([0-9]*\) at .*/\1/p' <<<"$out" | sort -u | paste -sd, -)
  fi
  [ "$codes" = "$code" ] || die "the $name chain is not the test it claims to be:" \
    "expected X509 code $code, openssl verify said: $out"
  echo "$name $port $code" >>"$WORK/cases"
  SPECS+=("$name=$port=$WORK/$name.chain=$WORK/$name.key")
  CASES=$((CASES + 1))
}
add_case valid        4450 0  inter
add_case expired      4451 10 inter
add_case notyetvalid  4452 9  inter
add_case wrongname    4453 62 inter
add_case nointer      4454 20
add_case noncaissuer  4455 79 notca
add_case untrusted    4456 19 otherroot
add_case selfsigned   4457 18
echo "h3 verify: $CASES chains generated and preflighted"

# wait_for <what> <pid> <log> <command...>: until the command succeeds, or die.
wait_for() {
  local what=$1 pid=$2 log=$3
  shift 3
  for _ in $(seq 1 100); do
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
H3V_VALID_PORT=4450 H3V_EXPIRED_PORT=4451 \
  caddy run --config "$DIR/verify.Caddyfile" --adapter caddyfile \
  >"$WORK/caddy.out" 2>&1 &
CADDY_PID=$!
wait_for "the h2 origins" "$CADDY_PID" "$WORK/caddy.out" port_open 4460
wait_for "the h2 origins" "$CADDY_PID" "$WORK/caddy.out" port_open 4461

export NAVI_H3V_CASES="$WORK/cases" NAVI_H3V_LOG="$WORK/origin.log"
FAILED=0
# probe <caFile name or ""> <args...>: one process, so a step that changes the default
# store through SSL_CERT_FILE is not answered from an SSL_CTX cached by another.
probe() {
  local ca=$1
  shift
  NAVI_H3V_CA="${ca:+$WORK/$ca.pem}" timeout 180 "$WORK/$PROBE" "$@" \
    | tee -a "$WORK/results" || FAILED=1
}

for PROBE in sync async chronos; do
  case $PROBE in
    sync) define=() ;;
    async) define=(-d:useAsync) ;;
    chronos) define=(-d:useChronos) ;;
  esac
  echo ">>> h3 certificate verification: $PROBE"
  nim c --hints:off --path:"$ROOT/src" -d:ssl -d:naviHttp3 "${define[@]}" \
    --nimcache:"$WORK/cache-$PROBE" -o:"$WORK/$PROBE" "$DIR/verify_test.nim"

  probe root matrix
  # The default store, which on this leg honours SSL_CERT_FILE: the same origin is
  # accepted when the store holds its root and refused when it holds another root or
  # nothing at all.
  SSL_CERT_FILE="$WORK/root.pem" probe "" store valid ok
  SSL_CERT_FILE="$WORK/otherroot.pem" probe "" store valid 20
  probe "" store valid 20
  # caFile replaces the default store rather than adding to it.
  SSL_CERT_FILE="$WORK/root.pem" probe otherroot store valid 20
  probe root fallback https://localhost:4460/ https://localhost:4461/
done

[ "$FAILED" -eq 0 ] || die "FAILED, see the FAIL lines above"
# A probe that quietly ran less than it should must not pass: 8 cases with verification
# off and on, 4 trust-store steps and 2 fallback steps, on 3 backends.
EXPECTED=$(((8 * 2 + 4 + 2) * 3))
RAN=$(sed -n 's/^checks=//p' "$WORK/results" | awk '{ n += $1 } END { print n + 0 }')
[ "$RAN" -eq "$EXPECTED" ] || die "$RAN checks ran, expected $EXPECTED"
echo "NAVI HTTP/3 VERIFY OK ($RAN checks)"
