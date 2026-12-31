// The server for js_hostile.sh. It speaks HTTP/1.1 on the bare socket, since node:http would
// not send half of this. Each path is one behaviour.
import net from 'node:net';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';

const HOST = '127.0.0.1', PORT = 9540;
const hits = {};                      // requests by path
let held = [];                        // answers that wait for /release

const answer = (status, headers = {}, body = '') => Buffer.from(`HTTP/1.1 ${status} X\r\n` +
  Object.entries({'content-length': body.length, ...headers})
    .flatMap(([k, v]) => [].concat(v).map((one) => `${k}: ${one}\r\n`)).join('') +
  '\r\n' + body, 'latin1');                               // one character for each byte

const paths = {
  '/nobody': (c, r) => c.write(`HTTP/1.1 ${r.query} X\r\n\r\n`),
  '/cut': (c, r) => c.write('HTTP/1.1 200 X\r\ncontent-length: 10\r\n\r\nabc', () => c.destroy()),
  '/events-cut': (c, r) => {
    c.write('HTTP/1.1 200 X\r\ncontent-type: text/event-stream\r\ncontent-length: 99\r\n\r\n' +
      'data: one\n\n');
    setTimeout(() => c.destroy(), 50);
  },
  '/ws': (c, r, fields = '') => {
    const accept = createHash('sha1').update(r.headers['sec-websocket-key'] +
      '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    c.write('HTTP/1.1 101 X\r\nupgrade: websocket\r\nconnection: upgrade\r\n' +
      `sec-websocket-accept: ${accept}\r\n${fields}\r\n`);
    c.write(Buffer.concat([Buffer.from([0x81, r.query.length]), Buffer.from(r.query, 'latin1')]));
  },
  // ?SUBPROTOCOL that nobody offered. And one that tells what was offered.
  '/ws-protocol': (c, r) => paths['/ws'](c, r, `sec-websocket-protocol: ${r.query}\r\n`),
  '/ws-offer': (c, r) => paths['/ws'](c, {...r, query: r.headers['sec-websocket-protocol'] ?? 'nothing'}),
  // ?N chunks in one write, or ?N messages
  '/chunks-many': (c, r) => c.write('HTTP/1.1 200 X\r\ntransfer-encoding: chunked\r\n\r\n' +
    '1\r\nx\r\n'.repeat(r.query) + '0\r\n\r\n'),
  '/ws-many': (c, r) => {
    paths['/ws'](c, {...r, query: 'x'});
    c.write(Buffer.from(Array(r.query - 1).fill([0x81, 1, 0x78]).flat()));
  },
  '/status': (c, r) => c.write(answer(r.query)),
  '/bytes': (c, r) => c.write(answer(200, {'x-latin': 'caf\xe9 \xff', 'set-cookie': 'a=\xe9'},
    Buffer.from(r.query, 'hex').toString('latin1'))),
  '/header': (c, r) => c.write(answer(200, {}, r.headers['x-bytes'])),
  // endless?[STATUS ]HEADERS. Not quite endless, so that a client which reads on ends.
  '/endless': (c, r) => {                     // counts the bytes that were taken
    if (r.headers.authorization) return c.write(answer(200, {}, 'let in'));
    const [, status, headers] = /^(?:(\d+) )?(.*)/s.exec(r.query);
    c.write(`HTTP/1.1 ${status ?? 200} X\r\n${headers}\r\n\r\n`);
    if (r.method === 'HEAD') return;
    hits.open = (hits.open ?? 0) + 1;
    c.on('close', () => { hits.open--; });
    let left = 1000;
    const more = () => {
      while (left > 0 && !c.destroyed) {
        left--;
        hits.sent = (hits.sent ?? 0) + 16384;
        if (!c.write(Buffer.alloc(16384, 'a'))) return c.once('drain', more);
      }
      c.end();
    };
    more();
  },
  '/hits': (c, r) => c.write(answer(200, {}, String(hits[r.query] ?? 0))),
  '/silent': (c) => {
    hits.waiting = (hits.waiting ?? 0) + 1;
    c.on('close', () => { hits.waiting--; });
  },
  '/gzip': (c, r) => c.write(answer(200, {'content-encoding': 'gzip'}, gzipSync(r.query).toString('latin1'))),
  '/stall': (c, r) => c.write('HTTP/1.1 200 X\r\ncontent-length: 10\r\n\r\nabc'),
  '/busy': (c, r) => c.write(answer(503, {'retry-after': 5})),
  '/events': (c, r) => c.write('HTTP/1.1 200 X\r\ncontent-type: text/event-stream\r\n\r\n' +
    `data: ${hits['/events']}\n\n`),       // and nothing more
  '/events-two': (c, r) => {
    c.write('HTTP/1.1 200 X\r\ncontent-type: text/event-stream\r\n\r\ndata: one\n\n');
    setTimeout(() => c.write('data: two\n\n'), 50);
  },
  '/events-id': (c, r) => c.write(answer(200, {'content-type': 'text/event-stream'},
    `retry: 1\nid: ${hits['/events-id']}\ndata: after ${r.headers['last-event-id']}\n\n`)),
  // ?N events in one write, and the end
  '/events-many': (c, r) => c.write(answer(200, {'content-type': 'text/event-stream'},
    'data: x\n\n'.repeat(Number(r.query)))),
  '/events-once': (c, r) => c.write(answer(200, {'content-type': 'text/event-stream'},
    'retry: 20000\ndata: one\n\n')),
  // to?STATUS LOCATION, with a cookie that is set on the way
  '/to': (c, r) => c.write(answer(r.query.split(' ')[0],
    {location: r.query.split(' ')[1], 'set-cookie': ['session=abc; Path=/', 'own=1; Path=/to']})),
  // held?STATUS LOCATION: answers when /release is asked for
  '/held': (c, r) => { held.push(() => c.write(answer(r.query.split(' ')[0],
    {location: r.query.split(' ')[1], 'www-authenticate': 'Digest realm="a", nonce="b"'}, 'held'))); },
  '/release': (c) => { held.forEach((go) => go()); held = []; c.write(answer(200)); },
  '/loop': (c, r) => c.write(answer(302, {location: `/loop?${Number(r.query || 0) + 1}`})),
  '/echo': (c, r) => c.write(answer(200, {}, JSON.stringify({method: r.method, host: r.headers.host,
    type: r.headers['content-type'], length: r.headers['content-length'],
    cookie: r.headers.cookie, auth: r.headers.authorization, body: r.body.toString('latin1')}))),
  '/events-echo': (c, r) => c.write(answer(200, {'content-type': 'text/event-stream'},
    `data: ${r.headers.cookie}\n\n`)),
  // Digest with ?ALGORITHM (RFC 7616), user:pass. Of ?A+B each gets a challenge of its own,
  // which `fetch` folds into one value. After ?A STATUS LOCATION the answer is a redirect.
  '/digest': (c, r) => {
    const [offer, status, location] = r.query.split(' ');
    const algorithms = offer.split('+');
    const [, field] = /^Digest (.*)/.exec(r.headers.authorization ?? '') ?? [];
    const got = Object.fromEntries([...(field ?? '').matchAll(/(\w+)="?([^",]*)"?/g)].map((m) => [m[1], m[2]]));
    const hash = (s) => createHash(got.algorithm === 'SHA-256' ? 'sha256' : 'md5').update(s).digest('hex');
    const wanted = hash([hash('user:here:pass'), 'n0nce', got.nc, got.cnonce, 'auth',
      hash(`${r.method}:${r.target}`)].join(':'));
    if (field && got.uri === r.target && got.response === wanted && got.opaque === `of ${got.algorithm}`)
      c.write(location ? answer(status, {location}) : answer(200, {}, 'in:' + r.body.toString('latin1')));
    else c.write(answer(401, {'www-authenticate': algorithms.map((a) => a === 'Basic'
      ? 'Basic realm="here, or there", charset="UTF-8"'
      : `Digest realm="here", nonce="n0nce", qop="auth", algorithm=${a}, opaque="of ${a}"`)
      .join('\r\nwww-authenticate: ')}, 'who are you?'));
  },
  '/size': (c, r) => c.write(answer(200, {}, String(r.body.length))),
  '/hangup': (c) => c.destroy(),
  '/ok': (c, r) => c.write(answer(200, {}, r.query)),
};

net.createServer((c) => {
  let pending = Buffer.alloc(0);
  c.on('error', () => {});
  c.on('data', (chunk) => {
    pending = Buffer.concat([pending, chunk]);
    for (;;) {
      const end = pending.indexOf('\r\n\r\n');
      if (end < 0) return;
      const [line, ...fields] = pending.subarray(0, end).toString('latin1').split('\r\n');
      const headers = Object.fromEntries(fields.map((f) =>
        [f.slice(0, f.indexOf(':')).toLowerCase(), f.slice(f.indexOf(':') + 1).trim()]));
      const size = Number(headers['content-length'] ?? 0);
      if (pending.length < end + 4 + size) return;
      const body = pending.subarray(end + 4, end + 4 + size);
      pending = pending.subarray(end + 4 + size);
      const [method, target] = line.split(' ');
      const [path, query] = target.split(/\?(.*)/s);
      hits[path] = (hits[path] ?? 0) + 1;
      (paths[path] ?? paths['/echo'])(c, {method, target, path, query: Buffer.from(decodeURIComponent(query ?? '')).toString('latin1'), headers, body});
    }
  });
}).listen(PORT, HOST, () => console.log('ready'));
