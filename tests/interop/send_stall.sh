#!/usr/bin/env bash
# Uploads and WebSocket sends to a peer that stops reading, or reads slowly: on a plain
# connection, over TLS and inside an https:// proxy's TLS, over h1 and h2, on the sync,
# asyncdispatch and chronos clients. See send_stall.nim.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tests/interop/_win.sh"
command -v openssl >/dev/null || { echo "openssl not found"; exit 127; }
command -v python3 >/dev/null || { echo "python3 not found"; exit 127; }

work="$(mktemp -d)"
pids=""
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || true; done
  cd "$root"          # Windows cannot remove the shell's own cwd
  navi_rmtree "$work"
}
trap cleanup EXIT

navi_certgen "$work/key.pem" "$work/cert.pem" 127.0.0.1 "IP:127.0.0.1,DNS:127.0.0.1"
export NAVI_STALL_CA="$(navi_path "$work/cert.pem")"

# Most of the time is spent waiting, so the backends run side by side, each with servers
# of its own.
for backend in Sync Async Chronos; do
  if [ "$backend" = Chronos ] && ! nimble path chronos >/dev/null 2>&1; then
    [ -z "${CI:-}" ] || { echo "chronos is not installed"; exit 1; }
    echo "SKIP: chronos is not installed"
    continue
  fi
  # No threads here, and without them chronos lets the test keep its counters in globals.
  nim c --hints:off -w:off --threads:off -d:ssl -d:"naviStall$backend" ${NAVI_STALL_FLAGS:-} --path:"$root/src" \
    --nimcache:"$work/nc-$backend" -o:"$work/send_stall_$backend" \
    "$root/tests/interop/send_stall.nim"
done

port=9480
tests=""
for backend in Sync Async Chronos; do
  [ -x "$work/send_stall_$backend" ] || continue
  log="$work/accepts-$backend.log"
  : > "$log"
  python3 "$root/tests/interop/send_stall_servers.py" "$work/cert.pem" "$work/key.pem" \
    "$port" "$log" >"$work/srv-$backend.log" 2>&1 &
  pids="$pids $!"
  disown 2>/dev/null || true
  ready=""
  for _ in $(seq 1 100); do
    grep -qx ready "$work/srv-$backend.log" 2>/dev/null && { ready=1; break; }
    sleep 0.1
  done
  [ -n "$ready" ] || { echo "stall servers did not start"; cat "$work/srv-$backend.log"; exit 1; }
  NAVI_STALL_BASE="$port" NAVI_STALL_LOG="$(navi_path "$log")" "$work/send_stall_$backend" &
  tests="$tests $!"
  port=$((port + 10))
done
failed=0
for pid in $tests; do wait "$pid" || failed=1; done
exit "$failed"
