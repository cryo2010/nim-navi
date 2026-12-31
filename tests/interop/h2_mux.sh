#!/usr/bin/env bash
# What becomes of requests on the HTTP/2 connections of the async clients: an answer that
# comes before the request body is out, `close` with requests left on a connection that takes
# no new ones, and a WebSocket `close` that is cancelled.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tests/interop/_win.sh"
command -v openssl >/dev/null || { echo "openssl not found"; exit 127; }
command -v python3 >/dev/null || { echo "python3 not found"; exit 127; }

work="$(mktemp -d)"
srv=""
cleanup() {
  [ -n "$srv" ] && kill "$srv" 2>/dev/null || true
  cd "$root"          # Windows cannot remove the shell's own cwd
  navi_rmtree "$work"
}
trap cleanup EXIT

port=9471

navi_certgen "$work/key.pem" "$work/cert.pem" 127.0.0.1 "IP:127.0.0.1,DNS:127.0.0.1"

for client in asyncdispatch chronos; do
  : > "$work/log"
  python3 "$root/tests/interop/h2_mux_server.py" \
    "$work/cert.pem" "$work/key.pem" "$port" "$work/log" >"$work/srv.log" 2>&1 &
  srv=$!
  disown 2>/dev/null || true
  ready=""
  for _ in $(seq 1 50); do
    grep -qx ready "$work/srv.log" 2>/dev/null && { ready=1; break; }
    sleep 0.1
  done
  [ -n "$ready" ] || { echo "h2 server did not start"; cat "$work/srv.log"; exit 1; }

  export NAVI_H2_ADDR="127.0.0.1:$port"
  export NAVI_H2_CA="$(navi_path "$work/cert.pem")"
  export NAVI_H2_LOG="$(navi_path "$work/log")"
  flag=""
  [ "$client" = chronos ] && flag="-d:useChronos"
  echo "== requests on shared h2 connections, $client =="
  nim c -r --hints:off -d:ssl $flag --path:"$root/src" -o:"$work/h2_mux_$client" \
    "$root/tests/interop/h2_mux.nim"
  kill "$srv"; srv=""
  port=$((port + 1))
done
