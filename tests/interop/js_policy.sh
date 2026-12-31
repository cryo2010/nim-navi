#!/usr/bin/env bash
# navi/js deadline and retry policy runtime test, under Node: `timeouts.total` spans the
# retries and the middleware of a call, `timeouts.attempt` bounds a stream, an expired one is
# a TimeoutError, `retry.noReplay` sends once, and a retry carries the cookies of the answer
# before it. Needs Node 18+ (global fetch) and a Nim toolchain.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
command -v node >/dev/null || { echo "node not found (need Node 18+ for global fetch)"; exit 127; }

work="$(mktemp -d)"
srv=""
cleanup() { [ -n "$srv" ] && kill "$srv" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

cat > "$work/server.mjs" <<'JS'
import http from 'node:http';
let hits = 0;
const server = http.createServer((req, res) => {
  if (req.url === '/hits') { res.end(String(hits)); hits = 0; return; }
  hits++;
  const say = (status, headers, body) => { res.writeHead(status, headers); res.end(body); };
  if (req.url === '/silent') return;                              // no answer at all
  if (req.url === '/busy') { setTimeout(() => say(503, {}, 'busy'), 200); return; }
  if (req.url === '/later') { say(503, {'Retry-After': '30'}, 'later'); return; }
  if (req.url === '/drip') {                                      // a body without an end
    res.writeHead(200);
    const t = setInterval(() => res.write('x'), 50);
    req.socket.on('close', () => clearInterval(t));
    return;
  }
  if (req.url === '/drop') { req.socket.destroy(); return; }
  if (req.url === '/token') {                       // a 503 that sets what the retry needs
    const seen = req.headers.cookie ?? 'none';
    if (seen === 't=2') say(200, {}, seen);
    else say(503, {'Set-Cookie': seen === 't=1' ? 't=2' : 't=1'}, seen);
    return;
  }
  if (req.url === '/bad-date') {
    say(200, {'Set-Cookie': ['a=1; Expires=Sun, 06 Nov 2094 08:60:00 GMT',
                             'b=1', 'b=; Expires=Thu, 01-Jan-70 00:00:01 GMT']}, 'ok');
    return;
  }
  say(200, {}, req.url);
});
server.listen(9538, '127.0.0.1', () => console.log('ready'));
JS

nim js --hints:off --path:"$root/src" -o:"$work/client.js" \
  "$root/tests/interop/js_policy_client.nim"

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
