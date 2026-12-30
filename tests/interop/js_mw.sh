#!/usr/bin/env bash
# navi/js included middleware (mw.cache, mw.rateLimit) under Node, against a small HTTP
# server that numbers its answers. Needs Node 18+ (global fetch) and a Nim toolchain.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
command -v node >/dev/null || { echo "node not found (need Node 18+ for global fetch)"; exit 127; }

work="$(mktemp -d)"
srv=""
cleanup() { [ -n "$srv" ] && kill "$srv" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

cat > "$work/server.mjs" <<'EOF'
import http from 'node:http';
let count = 0;
const server = http.createServer((req, res) => {
  count += 1;
  if (req.url === '/silent') return;
  if (req.url === '/redirect') {
    res.writeHead(302, { Location: '/one?' + count, 'Cache-Control': 'no-store' });
    return res.end();
  }
  if (req.url === '/etag') {
    if (req.headers['if-none-match'] === '"1"') { res.writeHead(304); return res.end(); }
    res.setHeader('ETag', '"1"');
  } else {
    res.setHeader('Cache-Control', 'max-age=60');
  }
  if (req.url === '/vary-cookie') res.setHeader('Vary', 'Cookie');
  if (req.url === '/login') res.setHeader('Set-Cookie', 'sid=1; Path=/');
  res.end(req.url.split('?')[0] + ' ' + count);
});
server.listen(9523, '127.0.0.1', () => console.log('ready'));
EOF

nim js --hints:off --path:"$root/src" -o:"$work/client.js" \
  "$root/tests/interop/js_mw_client.nim"

node "$work/server.mjs" >"$work/srv.log" 2>&1 &
srv=$!
disown   # avoid bash's "Terminated" notice when the trap kills it
for _ in $(seq 1 50); do
  grep -q ready "$work/srv.log" 2>/dev/null && break
  sleep 0.1
done

node "$work/client.js"
