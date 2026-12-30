#!/usr/bin/env bash
# Runs hostile_test.nim, one process for each of its tests, on every client against
# hostile_origin.py: a crash is the failure of one test, not the end of the run. Prints
# `ok: <test> (<client>)` or `FAIL: <test> (<client>): <why>` for each.
#   NAVI_H3V_BACKENDS   the clients, "sync async chronos" if unset
#   NAVI_H3V_NIMFLAGS   more flags for the compiler
# With arguments only the tests named by them.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
TMP="$(mktemp -d)"
ORIGIN=
trap 'kill $ORIGIN 2>/dev/null || true; rm -rf "$TMP"' EXIT

OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$TMP/key.pem" -out "$TMP/cert.pem" \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
export NAVI_H3_CA="$TMP/cert.pem"
# No leak detection: std/asyncdispatch loses some memory for each exception (see verify.sh).
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1
# The memory of a thread is to go when the thread ends, as it may elsewhere: glibc keeps some
# stacks, with the heap that Nim has there, which hides a block that is freed too late.
export GLIBC_TUNABLES=glibc.pthread.stack_cache_size=0

BACKENDS=${NAVI_H3V_BACKENDS:-sync async chronos}
for backend in $BACKENDS; do
  # shellcheck disable=SC2086
  nim c --hints:off --warnings:off --path:"$ROOT/src" --nimcache:"$TMP/cache_$backend" \
    -d:ssl -d:naviHttp3 "-d:use${backend^}" ${NAVI_H3V_NIMFLAGS:-} \
    -o:"$TMP/hostile_$backend" "$DIR/hostile_test.nim" >"$TMP/build_$backend" 2>&1 &
done
wait
port=${NAVI_H3_HANDLES_PORT:-4440}
failures=0
for backend in $BACKENDS; do
  if [ ! -x "$TMP/hostile_$backend" ]; then cat "$TMP/build_$backend"; exit 1; fi
  name=$backend
  if [ "$name" = async ]; then name=asyncdispatch; fi
  for name_of_test in ${*:-$("$TMP/hostile_$backend" --list)}; do
    export NAVI_H3_HANDLES_PORT=$port NAVI_H3_HANDLES_LOG="$TMP/log"
    rm -f "$TMP/log"       # the one before must not be taken for this origin's
    python3 "$DIR/hostile_origin.py" "$port" "$TMP/cert.pem" "$TMP/key.pem" \
      >"$TMP/log" 2>"$TMP/errors" &
    ORIGIN=$!
    for _ in $(seq 1 300); do
      if grep -qs listening "$TMP/log"; then break; fi
      sleep 0.1
    done
    if timeout 150 "$TMP/hostile_$backend" "$name_of_test" >"$TMP/out" 2>&1; then
      echo "ok: $name_of_test ($name)"
    else
      failures=$((failures + 1))
      echo "FAIL: $name_of_test ($name): $(grep -a -m1 \
        'Error: unhandled\|AddressSanitizer\|SIGSEGV\|Exception message' "$TMP/out" || echo "no end")"
      tail -30 "$TMP/out" | sed 's/^/    /'
      tail -5 "$TMP/errors" | sed 's/^/    origin: /'
    fi
    kill -CONT $ORIGIN 2>/dev/null || true
    kill $ORIGIN 2>/dev/null || true
    wait $ORIGIN 2>/dev/null || true
    port=$((port + 10))
  done
done
if [ "$failures" -gt 0 ]; then
  echo "NAVI HTTP/3 HOSTILE: $failures failures"
  exit 1
fi
echo "NAVI HTTP/3 HOSTILE OK"
