#!/usr/bin/env bash
# TLS certificate conformance for navi's native TCP backends (sync, asyncdispatch
# and chronos): a local stand-in for badssl.com. A throwaway PKI, one recording
# server, and every certificate defect that must be refused, plus the default
# trust store. Entirely offline. HTTP/3 has its own verification path and its own
# suite (tests/interop/http3).
#
#   bash tests/interop/tls_conformance.sh
#
# What makes a check count is described in tls_conformance.nim; tls_sabotage.sh
# proves the suite fails when verification is broken. Exit status: 0 all passed,
# 1 a check failed, 3 the suite could not run (a certificate, the server, a build,
# or a missing prerequisite), which is never a pass.
#
# Needs OpenSSL 3 or newer, Python 3.8 or newer (built against OpenSSL) and the
# chronos package. Knobs:
#   NAVI_OPENSSL, NAVI_PYTHON         the programs to use
#   NAVI_TLS_REQUIRE_DEFAULT_STORE=1  fail, not skip, if the default trust store
#                                     cannot be tested here (set in CI)
#   CI=true (set by GitHub)           fail, not skip, without IPv6 loopback
#   NAVI_TLS_SKIP_CHRONOS=1           leave chronos out (local use only)
#   NAVI_TLS_NIMCACHE=<dir>           keep nim's caches between runs
#
# The default store never gets modified, on any machine:
#   Linux    the client runs in a private mount namespace where the system bundle
#            plus the test CA is bound, read-only, over the bundle std/net reads.
#            Takes root or passwordless sudo.
#   Windows  std/net reads cacert.pem beside the executable, so a copy of the
#            client gets one of its own.
#   macOS    a library loaded into the client alone (tls_store_redirect.c) opens the
#            system bundle plus the test CA where the client opens the system bundle.
#            Takes no privileges.
# On macOS the sync client also runs everything on Apple's LibreSSL, which navi falls
# back to on a Mac without OpenSSL 3.
set -euo pipefail
umask 077

root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tests/interop/_win.sh"

abort() { echo "tls_conformance: $*" >&2; exit 3; }

# The ambient environment must not take part: navi reads the proxy variables, and
# the helper programs read the OpenSSL ones.
unset SSL_CERT_FILE SSL_CERT_DIR OPENSSL_CONF http_proxy https_proxy all_proxy \
      no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY

require_store="${NAVI_TLS_REQUIRE_DEFAULT_STORE:-}"
backends=(sync asyncdispatch chronos)
if [ -n "${NAVI_TLS_SKIP_CHRONOS:-}" ]; then
  [ -z "$require_store" ] || abort "NAVI_TLS_SKIP_CHRONOS is not allowed in CI"
  echo "NOTE: chronos left out by NAVI_TLS_SKIP_CHRONOS; its verification is NOT tested"
  backends=(sync asyncdispatch)
fi

# --- prerequisites ------------------------------------------------------------
openssl="${NAVI_OPENSSL:-}"
if [ -z "$openssl" ] && command -v brew >/dev/null 2>&1; then
  openssl="$(brew --prefix openssl@3 2>/dev/null)/bin/openssl"   # Apple's is LibreSSL
  [ -x "$openssl" ] || openssl=""
fi
[ -n "$openssl" ] || openssl=openssl
case "$("$openssl" version 2>&1 | tr -d '\r')" in
  "OpenSSL "[3-9]*) ;;
  *) abort "needs OpenSSL 3 or newer, but '$openssl' is: $("$openssl" version 2>&1 || true)" ;;
esac

python=""
for candidate in "${NAVI_PYTHON:-}" python3 python; do
  [ -n "$candidate" ] || continue
  if "$candidate" -I -c 'import ssl, sys
sys.exit(sys.version_info < (3, 8) or not ssl.OPENSSL_VERSION.startswith("OpenSSL"))' \
      >/dev/null 2>&1; then
    python="$(command -v "$candidate")"; break   # sudo may have another PATH
  fi
done
[ -n "$python" ] || abort "needs Python 3.8 or newer with an OpenSSL-based ssl module"

work="$(mktemp -d)"
server=""
cleanup() {
  [ -n "$server" ] && kill "$server" 2>/dev/null || true
  cd "$root"          # Windows cannot remove the shell's own cwd
  navi_rmtree "$work"   # takes the private keys with it
}
trap cleanup EXIT
cd "$work"

# --- build --------------------------------------------------------------------
cache="${NAVI_TLS_NIMCACHE:-$work/nimcache}"
echo "== building the client: ${backends[*]} =="
pids=()
for b in "${backends[@]}"; do
  define="-d:naviTlsSync"
  [ "$b" = asyncdispatch ] && define="-d:useAsync"
  [ "$b" = chronos ] && define="-d:useChronos"
  mkdir -p "bin/$b"
  # Each in its own directory: on Windows, Nim passes the linker its arguments in a file
  # there that is named after the project, which is the same one for all of them.
  (cd "bin/$b" && exec nim c --hints:off -d:ssl "$define" --path:"$root/src" \
    --nimcache:"$cache/$b" -o:"$work/bin/$b/client" \
    "$root/tests/interop/tls_conformance.nim") >"build-$b.log" 2>&1 </dev/null &
  pids+=($!)
done
built=1
for i in "${!backends[@]}"; do
  if ! wait "${pids[$i]}"; then
    built=""
    echo "--- the ${backends[$i]} client did not build:" >&2
    tail -n 40 "build-${backends[$i]}.log" >&2
  fi
done
[ -n "$built" ] || abort "build failed (chronos is required: nimble install chronos)"

# --- certificates and server --------------------------------------------------
echo "== certificates and server =="
bash "$root/tests/interop/tls_conformance_pki.sh" pki "$openssl" "$python" \
  || abort "certificate generation failed"

"$python" -I "$root/tests/interop/tls_conformance_server.py" pki ready "$work" \
  >server.log 2>&1 </dev/null &
server=$!
disown 2>/dev/null || true
for _ in $(seq 1 300); do
  [ -s ready ] && break
  kill -0 "$server" 2>/dev/null || break
  sleep 0.1
done
[ -s ready ] || { cat server.log >&2; abort "the server did not start"; }
tr -d '\r' <server.log

has_ip6=1
if ! grep -q '^port.valid-ip6=' ready; then
  has_ip6=""
  [ -z "$require_store" ] && [ "${CI:-}" != true ] \
    || abort "IPv6 literals must be tested here, but ::1 cannot be bound"
  echo "SKIP: certificate checks for IPv6 literals are NOT tested: ::1 cannot be bound"
fi

# --- running the client -------------------------------------------------------
# Some cases set no timeout on purpose, so every client runs under this.
# NAVI_TLS_PRELOAD becomes the client's DYLD_INSERT_LIBRARIES only here, because
# macOS drops DYLD_* on the way through a system program such as `env`.
cat > bounded.py <<'PY'
import os
import subprocess
import sys
env = dict(os.environ)
preload = env.pop("NAVI_TLS_PRELOAD", "")
if preload:
    env["DYLD_INSERT_LIBRARIES"] = preload
try:
    sys.exit(subprocess.run(sys.argv[2:], timeout=int(sys.argv[1]), env=env).returncode)
except subprocess.TimeoutExpired:
    sys.exit("the client was still running after %s s" % sys.argv[1])
PY
bounded=("$python" -I "$work/bounded.py" 180)
total=0
failed=0
run_client() { # backend mode expected-checks command...
  local backend="$1" mode="$2" want="$3" status=0 line counts
  shift 3
  "$@" "$mode" "$work_native/ready" "$work_native/pki" >client.log 2>&1 </dev/null || status=$?
  tr -d '\r' <client.log
  line="$(tr -d '\r' <client.log | grep -F "tls_conformance [$backend] $mode: " || true)"
  counts="$(printf '%s\n' "$line" \
              | sed -n 's/^.*: \([0-9]*\) passed, \([0-9]*\) failed$/\1 \2/p')"
  # No summary, or a different number of checks than this script expects, means
  # the client crashed or skipped something. A pass must not be able to hide that.
  [ -n "$counts" ] || abort "the $backend client did not finish '$mode' (exit $status)"
  [ $((${counts% *} + ${counts#* })) -eq "$want" ] \
    || abort "the $backend client ran $((${counts% *} + ${counts#* })) '$mode' checks, not $want"
  if [ "$status" -ne 0 ] || [ "${counts#* }" -ne 0 ]; then failed=1; fi
  total=$((total + want))
}
work_native="$(navi_path "$work")"
client() { navi_bin "$work/bin/$1/client"; }

cases_checks=189
[ -z "$navi_on_windows" ] || cases_checks=$((cases_checks - 17))   # no Unix sockets
[ -n "$has_ip6" ] || cases_checks=$((cases_checks - 5))
reject_checks=3
accept_checks=8
weak_checks=11   # LibreSSL only: see runWeak in tls_conformance.nim

echo "== certificate defects, trust from caFile =="
for b in "${backends[@]}"; do
  run_client "$b" cases "$cases_checks" "${bounded[@]}" "$(client "$b")"
done

# --- Apple's LibreSSL ---------------------------------------------------------
# What navi falls back to on a Mac without OpenSSL 3. It leaves part of the
# verification to navi (`installChainCheck` in openssl_ctx.nim), so it gets every case
# above, and the weak keys and protocols OpenSSL 3 refuses by its security level. One
# backend will do: all three build their context, and bind the name, alike.
libressl=""
if [ "$(uname -s)" = Darwin ]; then
  mkdir -p "$work/bin/libressl"
  nim c --hints:off -d:ssl -d:naviTlsSync -d:naviTlsLabel=libressl -d:naviNoOpenSSLRpath \
    --path:"$root/src" --nimcache:"$cache/libressl" -o:"$work/bin/libressl/client" \
    "$root/tests/interop/tls_conformance.nim" >build-libressl.log 2>&1 </dev/null \
    || { tail -n 40 build-libressl.log >&2; abort "the LibreSSL client did not build"; }
  library="$("$work/bin/libressl/client" library)"
  if [ "$library" != 20000000 ]; then
    library="a client without navi's rpaths loads OpenSSL 0x$library, not LibreSSL"
    [ -z "$require_store" ] || abort "LibreSSL must be tested here, but $library"
    echo "SKIP: LibreSSL is NOT tested: $library"
  else
    libressl="$work/bin/libressl/client"
    echo "== certificate defects on Apple's LibreSSL, sync only =="
    run_client libressl cases "$cases_checks" "${bounded[@]}" "$libressl"
    run_client libressl weak "$weak_checks" "${bounded[@]}" "$libressl"
  fi
fi

# --- the default trust store --------------------------------------------------
# std/net's own search order; the Linux and Windows halves below rely on it.
store=""
if [ -n "$navi_on_windows" ]; then
  while IFS= read -r dir; do
    if [ -f "$dir/cacert.pem" ]; then store="$dir/cacert.pem"; break; fi
  done < <(printf '%s\n' "$PATH" | tr ':' '\n')
elif [ "$(uname -s)" = Linux ]; then
  store=/etc/ssl/certs/ca-certificates.crt
  [ -f "$store" ] || store=""
else
  store=/etc/ssl/cert.pem
fi
{ if [ -n "$store" ]; then cat "$store"; echo; fi; cat pki/ca.crt; } > bundle.pem
# A directory OpenSSL can look a CA up in: <subject hash>.0.
mkdir hashed
cp pki/ca.crt "hashed/$("$openssl" x509 -subject_hash -noout -in pki/ca.crt | tr -d '\r').0"

# Each control below offers the test CA through one variable, with the other unset.
# OpenSSL's own default lookup, which honours both, must accept what it is offered;
# otherwise navi's refusal would say nothing about navi. With neither it must refuse.
from_file=(SSL_CERT_FILE="$work_native/bundle.pem")
from_dir=(SSL_CERT_DIR="$work_native/hashed")
openssl_accepts() {
  env "$@" "$openssl" verify -no-CAstore -untrusted pki/int.crt pki/valid.crt >verify.log 2>&1
}
openssl_accepts "${from_file[@]}" || { cat verify.log >&2; abort "the SSL_CERT_FILE control is void"; }
openssl_accepts "${from_dir[@]}" || { cat verify.log >&2; abort "the SSL_CERT_DIR control is void"; }
! openssl_accepts || abort "openssl trusts the test CA without being told to"

store_control() { # mode description [environment assignments]
  local mode="$1"
  echo "== default store, $2: must reject =="
  shift 2
  for b in "${backends[@]}"; do
    run_client "$b" "$mode" "$reject_checks" env "$@" "${bounded[@]}" "$(client "$b")"
  done
}
store_control store-reject "without the test CA"
# navi's TCP backends do not let the environment replace the trust store. A change
# there is a policy change, and this is where it shows.
store_control store-env-file "SSL_CERT_FILE offering the test CA" "${from_file[@]}"
store_control store-env-dir "SSL_CERT_DIR offering the test CA" "${from_dir[@]}"

skipped() { # reason
  [ -z "$require_store" ] || abort "default-store acceptance is required here, but $1"
  echo "SKIP: default-store acceptance is NOT tested: $1"
}

if [ -n "$navi_on_windows" ]; then
  echo "== default store holding the test CA (cacert.pem beside the executable) =="
  for b in "${backends[@]}"; do
    mkdir -p "trusted/$b"
    cp "$(client "$b")" "trusted/$b/"
    cp bundle.pem "trusted/$b/cacert.pem"
    run_client "$b" store-accept "$accept_checks" \
      "${bounded[@]}" "$(navi_bin "$work/trusted/$b/client")"
  done
elif [ "$(uname -s)" = Linux ]; then
  as_root=(env)
  [ "$(id -u)" -eq 0 ] || as_root=(sudo -n)
  if [ -z "$store" ]; then
    skipped "/etc/ssl/certs/ca-certificates.crt does not exist"
  elif ! "${as_root[@]}" unshare -m sh -c \
      'mount --bind "$1" "$2" && command -v setpriv >/dev/null' \
      sh "$work/bundle.pem" "$store" >probe.log 2>&1; then
    cat probe.log
    skipped "no private mount namespace (needs root or passwordless sudo, and setpriv)"
  else
    echo "== default store holding the test CA (private mount namespace) =="
    before="$(sha256sum "$store")"
    library_path=()   # sudo drops it, and it may be how the client finds OpenSSL
    [ -z "${LD_LIBRARY_PATH:-}" ] || library_path=(LD_LIBRARY_PATH="$LD_LIBRARY_PATH")
    # Root only sets the namespace up; the client runs as the original user.
    in_namespace='set -e
      mount --bind "$1" "$2"
      mount -o remount,bind,ro "$2"
      uid="$3"; gid="$4"; shift 4
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs "$@"'
    for b in "${backends[@]}"; do
      run_client "$b" store-accept "$accept_checks" \
        "${as_root[@]}" unshare -m sh -c "$in_namespace" sh "$work/bundle.pem" "$store" \
        "$(id -u)" "$(id -g)" env ${library_path[@]+"${library_path[@]}"} \
        "${bounded[@]}" "$(client "$b")"
    done
    [ "$before" = "$(sha256sum "$store")" ] || abort "the system trust store changed"
    store_control store-reject "after the namespace is gone"
  fi
else
  redirect="$work/store_redirect.dylib"
  if [ ! -f "$store" ]; then
    skipped "$store does not exist"
  elif ! cc -dynamiclib -O1 -Wall -Werror -o "$redirect" \
      "$root/tests/interop/tls_store_redirect.c" >redirect.log 2>&1; then
    cat redirect.log
    skipped "the store redirect did not build"
  else
    before="$(shasum -a 256 "$store")"
    cp "$store" plain.pem
    redirected() { # file to read in place of the store
      store_env=(NAVI_TLS_PRELOAD="$redirect" NAVI_TLS_STORE_FROM="$store"
                 NAVI_TLS_STORE_TO="$1")
    }
    # The redirect alone must not be what makes a certificate acceptable.
    redirected "$work/plain.pem"
    store_control store-reject "redirected to an unchanged copy" "${store_env[@]}"
    redirected "$work/bundle.pem"
    echo "== default store holding the test CA (redirected inside the client only) =="
    for b in "${backends[@]}"; do
      run_client "$b" store-accept "$accept_checks" \
        env "${store_env[@]}" "${bounded[@]}" "$(client "$b")"
    done

    # std/net picks the store the same way whichever library is loaded, but the
    # library opens it.
    if [ -n "$libressl" ]; then
      echo "== the same three on Apple's LibreSSL =="
      run_client libressl store-reject "$reject_checks" "${bounded[@]}" "$libressl"
      redirected "$work/plain.pem"
      run_client libressl store-reject "$reject_checks" \
        env "${store_env[@]}" "${bounded[@]}" "$libressl"
      redirected "$work/bundle.pem"
      run_client libressl store-accept "$accept_checks" \
        env "${store_env[@]}" "${bounded[@]}" "$libressl"
    fi

    [ "$before" = "$(shasum -a 256 "$store")" ] || abort "the system trust store changed"
    store_control store-reject "after the redirect"
  fi
fi

[ "$failed" -eq 0 ] || { echo "tls_conformance: FAILED ($total checks ran)"; exit 1; }
echo "tls_conformance: all $total checks passed (${backends[*]})"
