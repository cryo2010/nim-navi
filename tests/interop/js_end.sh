#!/usr/bin/env bash
# How a streamed body and an event stream end on navi/js: after an error every read raises
# it, a tripped token ends both, and only a complete body has an end. Runs the compiled
# client under Node (18+, for the global fetch).
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
command -v node >/dev/null || { echo "node not found (need Node 18+ for global fetch)"; exit 127; }

work="$(mktemp -d)"
srv=""
cleanup() { [ -n "$srv" ] && kill "$srv" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

cat > "$work/server.mjs" <<'JS'
import http from 'node:http';
const server = http.createServer((req, res) => {
  if (req.url === '/hang') return;                   // no answer at all
  res.writeHead(200, {'Content-Type': 'text/event-stream'});
  res.write('data: one\n\n');                        // /quiet says no more
  if (req.url === '/cut') setTimeout(() => res.destroy(), 100);
});
server.listen(9537, '127.0.0.1', () => console.log('ready'));
JS

nim js --hints:off --path:"$root/src" -o:"$work/client.js" \
  "$root/tests/interop/js_end_client.nim"

node "$work/server.mjs" >"$work/srv.log" 2>&1 &
srv=$!
disown   # avoid bash's "Terminated" notice when the trap kills it
for _ in $(seq 1 50); do
  grep -qx ready "$work/srv.log" 2>/dev/null && break     # ("already in use" is another)
  sleep 0.1
done
grep -qx ready "$work/srv.log" || { echo "the server did not start:"; cat "$work/srv.log"; exit 1; }

node "$work/client.js" | tee "$work/out.log"
grep -q "all checks passed" "$work/out.log"          # (node exits 0 with a promise pending)
