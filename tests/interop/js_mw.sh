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
import { createHash } from 'node:crypto';
const md5 = (s) => createHash('md5').update(s).digest('hex');
let count = 0;
const server = http.createServer((req, res) => {
  count += 1;
  if (req.url === '/silent') return;
  if (req.url === '/count') { count -= 1; return res.end(String(count)); }
  if (req.url === '/moved' || req.url === '/away') {        // may be cached, says the redirect
    res.writeHead(302, { 'Cache-Control': 'max-age=60', 'Set-Cookie': 'hop=' + count,
      Location: req.url === '/moved' ? '/one?moved' : 'http://localhost:9523/one?away' });
    return res.end();
  }
  if (req.url.startsWith('/digest')) {                      // user:pass, MD5 without qop
    const got = Object.fromEntries([...(req.headers.authorization ?? '')
      .matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1], m[2]]));
    if (got.response !== md5(md5(got.username + ':r:pass') + ':n:' + md5('GET:' + req.url))) {
      res.writeHead(401, { 'WWW-Authenticate': 'Digest realm="r", nonce="n"' });
      return res.end();
    }
    res.setHeader('Cache-Control', 'max-age=60');
    return res.end(got.username + ' ' + count);
  }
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
  if (req.url.startsWith('/vary-cookie')) res.setHeader('Vary', 'Cookie');
  if (req.url === '/login' || req.url === '/vary-cookie?set') res.setHeader('Set-Cookie', 'sid=1; Path=/');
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
  grep -qx ready "$work/srv.log" 2>/dev/null && break     # ("already in use" is another)
  sleep 0.1
done
grep -qx ready "$work/srv.log" || { echo "the server did not start:"; cat "$work/srv.log"; exit 1; }

node "$work/client.js" | tee "$work/out.log"
grep -q "all checks passed" "$work/out.log"          # (node exits 0 with a promise pending)
