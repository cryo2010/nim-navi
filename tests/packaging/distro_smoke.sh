#!/bin/sh
# Distro smoke test: does a fresh Linux machine run a navi program with nothing
# but its distro's packages? Run as root inside a stock image, with the checkout
# mounted read-only:
#
#   docker run --rm -v "$PWD:/navi:ro" debian:12 sh /navi/tests/packaging/distro_smoke.sh
#   docker run --rm -v "$PWD:/navi:ro" alpine:3.22 sh /navi/tests/packaging/distro_smoke.sh
#
# It installs a C toolchain and the distro's OpenSSL, builds Nim from the release
# tarball (distro Nim packages lag navi's floor, and Nim's prebuilt binaries are
# glibc/x86_64 only), then compiles a consumer of each native entry from a
# directory outside the checkout, so the repo's nim.cfg is not read: only what
# navi's own sources configure applies, as for anyone who `nimble add`s it. Each
# consumer runs with no loader path variables set, must bind OpenSSL >= 3 by
# name and must complete one real https GET (the distro's CA bundle included).
#
#   --remove-libssl   afterwards, force-remove the OpenSSL runtime package and
#                     require std/openssl's "could not load" error rather than a
#                     crash or a hang (Debian/Ubuntu only)
set -eu

remove_libssl=0
for arg in "$@"; do
  case "$arg" in
    --remove-libssl) remove_libssl=1 ;;
    *) echo "usage: distro_smoke.sh [--remove-libssl]" >&2; exit 2 ;;
  esac
done

nim_version="2.2.10"
checksums_version="v0.2.2"
root="${NAVI_ROOT:-/navi}"
work="$(mktemp -d)"
. /etc/os-release
echo "== $PRETTY_NAME ($(uname -m)) =="

case "$ID" in
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # ca-certificates pulls in the release's OpenSSL runtime (libssl3, or
    # libssl3t64 from Ubuntu 24.04 on) through the openssl package.
    apt-get install -y -qq --no-install-recommends gcc libc6-dev curl xz-utils \
      git ca-certificates >/dev/null ;;
  fedora)
    dnf install -y -q gcc curl xz git ca-certificates openssl-libs >/dev/null 2>&1
    # Fedora 45 moved openssl-libs to OpenSSL 4 (libssl.so.4), which Nim's
    # std/openssl does not load; the 3.x runtime is the openssl3-libs package.
    if ! ls /usr/lib64/libssl.so.3 >/dev/null 2>&1; then
      dnf install -y -q openssl3-libs >/dev/null 2>&1
    fi ;;
  alpine)
    apk add -q gcc musl-dev curl xz git ca-certificates libssl3 ;;
  *) echo "FAIL: no package recipe for $ID" >&2; exit 1 ;;
esac

echo "-- building Nim $nim_version from the release tarball"
# The Nim project's own source archive for the release commit, from GitHub: nim-lang.org
# is one more site whose outage would fail this. Same pin as .github/actions/setup-nim.
nim_build="2026-04-24-version-2-2-bfeb3146d1638b39f69007a4ae5a23e23ae4e5ef"
nim_sha256="7957b7ed004206bcf10bcc4f3b4744153878e62f2431552a9a8e9d3f40e8d5d5"
curl -fsSL --retry 5 --retry-connrefused -o "$work/nim.tar.xz" \
  "https://github.com/nim-lang/nightlies/releases/download/$nim_build/nim-$nim_version.tar.xz"
echo "$nim_sha256  $work/nim.tar.xz" | sha256sum -c - >/dev/null || {
  echo "FAIL: the Nim archive does not match its pinned SHA-256" >&2; exit 1; }
tar -xJf "$work/nim.tar.xz" -C "$work"
( cd "$work/nim-$nim_version" && sh build.sh >"$work/nim-build.log" 2>&1 ) || {
  tail -30 "$work/nim-build.log"; echo "FAIL: Nim did not build" >&2; exit 1; }
PATH="$work/nim-$nim_version/bin:$PATH"
nim --version | head -1

git -c advice.detachedHead=false clone -q --depth 1 -b "$checksums_version" https://github.com/nim-lang/checksums "$work/checksums"

consumer="$work/consumer"
mkdir -p "$consumer"
cat > "$consumer/app.nim" <<'NIM'
import std/[openssl, strutils, os]
when defined(naviEntryAsync):
  import navi/asyncdispatch
else:
  import navi
echo "openssl=", toHex(getOpenSSLVersion().int64, 8)
let api = newNavi()
var status = 0
for attempt in 1 .. 3:       # one retry budget for a runner network blip
  try:
    when defined(naviEntryAsync):
      status = waitFor(api.get("https://example.com/")).status
    else:
      status = api.get("https://example.com/").status
    break
  except CatchableError as e:
    echo "attempt ", attempt, ": ", e.msg
    os.sleep(2000)
echo "status=", status
NIM

build() {   # build <label> [nim flags...]
  label="$1"; shift
  echo "-- $label"
  ( cd "$consumer" && nim c --hints:off -d:ssl --path:"$root/src" \
      --path:"$work/checksums/src" --nimcache:"$work/cache/$label" "$@" \
      -o:"$consumer/$label" app.nim ) >"$work/$label.log" 2>&1 || {
    tail -30 "$work/$label.log"; echo "FAIL: $label did not build" >&2; exit 1; }
  out="$(env -u LD_LIBRARY_PATH "$consumer/$label" 2>&1)" || {
    code=$?
    printf '%s\n' "$out" | sed -e 's/^/   | /'
    echo "FAIL: $label exited $code (did std/openssl find libssl.so.3?)" >&2
    exit 1
  }
  printf '%s\n' "$out" | sed -e 's/^/   | /'
  ver="$(printf '%s\n' "$out" | sed -n 's/^openssl=//p')"
  [ -n "$ver" ] && [ "$((0x$ver))" -ge "$((0x30000000))" ] || {
    echo "FAIL: $label bound OpenSSL 0x${ver:-?}, want >= 3.0" >&2; exit 1; }
  printf '%s\n' "$out" | grep -qx 'status=200' || {
    echo "FAIL: $label did not complete an https GET" >&2; exit 1; }
  echo "   ok"
}

build sync
build async -d:naviEntryAsync

if [ "$remove_libssl" -eq 1 ]; then
  echo "-- without the OpenSSL runtime package"
  case "$ID" in
    debian|ubuntu)
      pkg="$(dpkg -S 'libssl.so.3' | head -1 | cut -d: -f1)"
      dpkg --remove --force-depends "$pkg" >/dev/null 2>&1 ;;
    *) echo "FAIL: --remove-libssl is Debian/Ubuntu only" >&2; exit 1 ;;
  esac
  set +e
  out="$(env -u LD_LIBRARY_PATH "$consumer/sync" 2>&1)"
  code=$?
  set -e
  printf '%s\n' "$out" | sed -e 's/^/   | /'
  if [ "$code" -eq 0 ] || ! printf '%s\n' "$out" | grep -q 'could not load: libssl'; then
    echo "FAIL: expected std/openssl's 'could not load: libssl' error and a non-zero exit (got $code)" >&2
    exit 1
  fi
  echo "   ok: clear load error, exit $code"
fi

echo "== $PRETTY_NAME: ok =="
