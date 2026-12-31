// HTTP/2 server (TLS) advertising SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441),
// accepting a WebSocket Extended CONNECT and echoing WS frames (client frames are
// masked; server frames must be unmasked). GET /big answers a 4 KiB body.
const http2 = require('http2');
const fs = require('fs');

function parseFrames(buf) {
  const frames = [];
  let off = 0;
  while (true) {
    if (buf.length - off < 2) break;
    const b0 = buf[off], b1 = buf[off + 1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let p = off + 2;
    if (len === 126) { if (buf.length - off < 4) break; len = buf.readUInt16BE(off + 2); p = off + 4; }
    else if (len === 127) { if (buf.length - off < 10) break; len = Number(buf.readBigUInt64BE(off + 2)); p = off + 10; }
    let mask = null;
    if (masked) { if (buf.length < p + 4) break; mask = buf.slice(p, p + 4); p += 4; }
    if (buf.length < p + len) break;
    let payload = buf.slice(p, p + len);
    if (masked) { const o = Buffer.alloc(len); for (let i = 0; i < len; i++) o[i] = payload[i] ^ mask[i & 3]; payload = o; }
    frames.push({ opcode, payload });
    off = p + len;
  }
  return [frames, buf.slice(off)];
}
function encodeFrame(opcode, payload) {
  const n = payload.length;
  let h;
  if (n < 126) h = Buffer.from([0x80 | opcode, n]);
  else if (n <= 0xffff) { h = Buffer.alloc(4); h[0] = 0x80 | opcode; h[1] = 126; h.writeUInt16BE(n, 2); }
  else { h = Buffer.alloc(10); h[0] = 0x80 | opcode; h[1] = 127; h.writeBigUInt64BE(BigInt(n), 2); }
  return Buffer.concat([h, payload]);
}

const server = http2.createSecureServer({
  key: fs.readFileSync('key.pem'),
  cert: fs.readFileSync('cert.pem'),
  settings: { enableConnectProtocol: true },
  ALPNProtocols: ['h2'],
});
server.on('stream', (stream, headers) => {
  if (headers[':method'] === 'CONNECT' && headers[':path'] === '/refuse') {
    stream.respond({ ':status': 403, 'x-reason': 'no entry' });
    stream.end();
  } else if (headers[':method'] === 'CONNECT' && headers[':protocol'] === 'websocket') {
    const answer = { ':status': 200, 'x-origin': 'interop', 'set-cookie': 'met=1; Secure',
      'x-got': `${headers.authorization || ''}|${headers.cookie || ''}` };
    const offered = headers['sec-websocket-protocol'];
    if (offered) answer['sec-websocket-protocol'] = offered.split(',').pop().trim();
    stream.respond(answer);
    let buf = Buffer.alloc(0);
    stream.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      let frames; [frames, buf] = parseFrames(buf);
      for (const f of frames) {
        if (f.opcode === 0x8) { stream.write(encodeFrame(0x8, f.payload)); stream.end(); }
        else stream.write(encodeFrame(f.opcode, f.payload)); // echo text/binary
      }
    });
    stream.on('error', () => {});
  } else if (headers[':path'] === '/big') {
    // A 4 KiB body for the clients' maxResponseBytes = 1024 check (#470).
    stream.respond({ ':status': 200, 'content-type': 'text/plain' });
    stream.end(Buffer.alloc(4096, 'b'));
  } else {
    stream.respond({ ':status': 404 });
    stream.end();
  }
});
server.listen(parseInt(process.env.WS_PORT || '8443'), '127.0.0.1', () => {
  console.log('WS_H2_SERVER_READY');
});
