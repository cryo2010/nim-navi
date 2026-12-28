#!/usr/bin/env bash
# https:// proxies (#483): TLS to the proxy, and the target's TLS inside it.
#
#   https_proxy.sh                run the checks on sync, asyncdispatch and chronos
#   https_proxy.sh leaks          run a request loop under Valgrind instead (Linux)
#
# https_proxy_servers.py plays every proxy and origin and logs what each was sent,
# which is what the "nothing before verification" checks read. The proxy is always
# dialled as `localhost` and the targets as `127.0.0.1`, and neither certificate is
# valid for the other's name, so checking the wrong identity on either hop fails.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tests/interop/_win.sh"
command -v openssl >/dev/null || { echo "openssl not found"; exit 127; }
command -v python3 >/dev/null || { echo "python3 not found"; exit 127; }
mode="${1:-check}"

work="$(mktemp -d)"
srv=""
cleanup() {
  [ -n "$srv" ] && kill "$srv" 2>/dev/null || true
  cd "$root"
  navi_rmtree "$work"
}
trap cleanup EXIT

# The conformance suite's PKI has the right shape already: `wrong-ip` is valid for
# localhost only and `wrong-name` for 127.0.0.1 only. The two good certificates get
# keys of their own so that a pin on one can never match the other.
bash "$root/tests/interop/tls_conformance_pki.sh" "$work/pki" openssl python3
(
  cd "$work/pki"
  issue() { # name subjectAltName extendedKeyUsage
    openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" \
      -subj "$(navi_subj "CN=navi test $1")" >/dev/null 2>&1
    printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=%s\nextendedKeyUsage=%s\n' \
      "$2" "$3" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 \
      -extfile "$1.ext" -out "$1.pem" >/dev/null 2>&1
  }
  issue proxy DNS:localhost serverAuth
  issue target IP:127.0.0.1 serverAuth
  issue client DNS:client.invalid clientAuth
)
pin() {
  openssl x509 -in "$work/pki/$1.pem" -pubkey -noout \
    | openssl pkey -pubin -outform der 2>/dev/null \
    | openssl dgst -sha256 -binary | openssl base64 | tr -d '\r\n'
}
export NAVI_HP_PROXY_PIN="$(pin proxy)" NAVI_HP_TARGET_PIN="$(pin target)"
export NAVI_HP_PKI="$(navi_path "$work/pki")"
export NAVI_HP_LOG="$(navi_path "$work/events.log")"
: > "$work/events.log"
# Nothing in the caller's environment may pick a route.
unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY

python3 "$root/tests/interop/https_proxy_servers.py" "$NAVI_HP_PKI" "$NAVI_HP_LOG" \
  "$(navi_path "$work/ports.env")" >"$work/servers.log" 2>&1 &
srv=$!
disown 2>/dev/null || true
for _ in $(seq 1 150); do
  [ -f "$work/ports.env" ] && break
  kill -0 "$srv" 2>/dev/null || break
  sleep 0.1
done
[ -f "$work/ports.env" ] || { echo "the servers did not start"; cat "$work/servers.log"; exit 1; }
. "$work/ports.env"

backends=(sync asyncdispatch)
if navi_have_chronos; then backends+=(chronos); else echo "chronos not installed; skipping it"; fi
mm="${NAVI_MM:-orc}"
for backend in "${backends[@]}"; do
  define=()
  case "$backend" in
    asyncdispatch) define=(-d:useAsync) ;;
    chronos)       define=(-d:useChronos) ;;
  esac
  build() { # output source [options]
    local out="$1" src="$2"; shift 2
    nim c --hints:off -d:ssl --mm:"$mm" --path:"$root/src" ${define[@]+"${define[@]}"} "$@" \
      -o:"$work/$out" "$root/tests/interop/$src"
  }
  if [ "$mode" = leaks ]; then
    build "leak_$backend" https_proxy_leak.nim -d:useMalloc -g --debugger:native
    echo "== https proxy, $backend ($mm) under Valgrind =="
    # Every awaited std/asyncdispatch or chronos future that fails loses its Nim
    # exception, message and stack trace, with no navi involved (50 rounds of a bare
    # `try: await failing() except` lose 50, with Nim 2.2.10 and chronos 4.6, orc and
    # arc): nim-lang/Nim#23615, fixed in 2.2.12. Those are all that is lost here as well, so on those backends only a
    # record that OpenSSL allocated counts as a leak. Invalid accesses and
    # descriptors count everywhere.
    kinds=none
    if [ "$backend" = sync ]; then kinds=definite,indirect; fi
    status=0
    valgrind --quiet --leak-check=full --show-leak-kinds=definite,indirect \
      --errors-for-leak-kinds="$kinds" --track-fds=yes --error-exitcode=1 \
      --suppressions="$root/tests/leakcheck/navi.supp" --log-file="$work/vg.log" \
      "$work/leak_$backend" || status=$?
    if [ "$status" -ne 0 ] || grep -qE 'lib(ssl|crypto)' "$work/vg.log"; then
      cat "$work/vg.log"
      echo "FAIL: https proxy, $backend: leak or memory error above (exit $status)"
      exit 1
    fi
  else
    build "https_proxy_$backend" https_proxy.nim
    echo "== https proxy, $backend ($mm) =="
    : > "$work/events.log"                 # the servers append; each backend starts fresh
    "$(navi_bin "$work/https_proxy_$backend")" || { echo "-- servers:"; cat "$work/servers.log"; exit 1; }
    # On a Mac without OpenSSL 3 navi runs on Apple's LibreSSL, which reports the end of
    # a nested session, and a refused certificate, in its own ways.
    if [ "$(uname -s)" = Darwin ]; then
      build "libressl_$backend" https_proxy.nim -d:naviNoOpenSSLRpath -d:naviHpLibre
      echo "== https proxy, $backend ($mm), LibreSSL =="
      : > "$work/events.log"
      "$work/libressl_$backend" || { echo "-- servers:"; cat "$work/servers.log"; exit 1; }
    fi
  fi
done
