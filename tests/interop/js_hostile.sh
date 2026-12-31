#!/usr/bin/env bash
# navi/js against a server that does its worst: bodies that are missing, broken, endless or
# never end, no answer at all, redirects, digest challenges, silent event streams. Every
# failure has to be an error of the documented type, in time. Runs the compiled client under
# Node (22+, for the global fetch and WebSocket). An argument picks the checks by name.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
command -v node >/dev/null || { echo "node not found (need Node 22+)"; exit 127; }

work="$(mktemp -d)"
srv=""
cleanup() { [ -n "$srv" ] && kill "$srv" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

for client in js_hostile js_exit; do
  nim js --hints:off --path:"$root/src" -o:"$work/$client.js" "$root/tests/interop/${client}_client.nim"
done

node "$root/tests/interop/js_hostile_server.mjs" >"$work/srv.log" 2>&1 &
srv=$!
disown   # avoid bash's "Terminated" notice when the trap kills it
for _ in $(seq 1 50); do
  grep -qx ready "$work/srv.log" 2>/dev/null && break     # ("already in use" is another)
  sleep 0.1
done
grep -qx ready "$work/srv.log" || { echo "the server did not start:"; cat "$work/srv.log"; exit 1; }

node --expose-gc "$work/js_hostile.js" "${1:-}" | tee "$work/out.log"
grep -q "all checks passed" "$work/out.log"          # (node exits 0 with a promise pending)
[ -z "${1:-}" ] || exit 0
node "$work/js_exit.js" | tee "$work/out.log"
grep -q "all checks passed" "$work/out.log"
