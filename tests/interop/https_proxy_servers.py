#!/usr/bin/env python3
"""Every peer of tests/interop/https_proxy.sh, in one process.

  https_proxy_servers.py <pki dir> <log file> <env file>

Listens on ephemeral ports, writes `export NAVI_HP_<NAME>=<port>` lines to <env
file> once all of them are up, and appends one line per event to <log file>:

  <server> <event> [detail]

The proxies log what the client let them see: `raw` (a TCP connection), `tls` (a
finished handshake, with the SNI, ALPN and client certificate the client offered),
`head` (each request head, base64) and `extra` (bytes read where none may come).

Not production code: just enough to exercise navi's https:// proxy support.
"""
import base64
import hashlib
import os
import select
import socket
import ssl
import struct
import sys
import threading
import time
import zlib

PKI, LOG, ENV = sys.argv[1:4]
BIG = 5 * 1024 * 1024 + 7
PATTERN = bytes(range(251)) * (BIG // 251 + 1)
USER, PASSWORD = "us er", "p@ss:w/rd"          # needs percent-encoding in a URL
AUTH = "Basic " + base64.b64encode((USER + ":" + PASSWORD).encode()).decode()

log_lock = threading.Lock()
log_file = open(LOG, "a", encoding="utf-8")
ports = {}


def log(server, event, detail=""):
    with log_lock:
        log_file.write(("%s %s %s" % (server, event, detail)).rstrip() + "\n")
        log_file.flush()


def listen(name, handler):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    ports[name] = srv.getsockname()[1]

    def one(sock):
        try:
            handler(name.lower(), sock)
        except (OSError, ssl.SSLError, EOFError) as e:
            log(name.lower(), "error", type(e).__name__)
        finally:
            sock.close()

    def loop():
        while True:
            sock, _ = srv.accept()
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:                      # macOS: the client has reset it already
                sock.close()
                continue
            threading.Thread(target=one, args=(sock,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def context(cert, alpn=None, ask_client_cert=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    key = os.path.join(PKI, cert + ".key")       # else the key the PKI's leaves share
    ctx.load_cert_chain(os.path.join(PKI, cert + ".pem"),
                        key if os.path.exists(key) else os.path.join(PKI, "server.key"))
    if alpn:
        ctx.set_alpn_protocols(alpn)
    if ask_client_cert:
        ctx.load_verify_locations(os.path.join(PKI, "ca.crt"))
        ctx.verify_mode = ssl.CERT_OPTIONAL
    return ctx


def read_head(sock, buf=b""):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise EOFError
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head + b"\r\n\r\n", rest


def fields(head):
    out = {}
    for line in head.decode("latin-1").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out.setdefault(k.strip().lower(), []).append(v.strip())
    return out


def reply(sock, body, status="200 OK", extra=""):
    sock.sendall(("HTTP/1.1 %s\r\nContent-Length: %d\r\n%s\r\n"
                  % (status, len(body), extra)).encode() + body)


# --- origins -------------------------------------------------------------------

def websocket(sock, head, buf):
    key = fields(head)["sec-websocket-key"][0]
    accept = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    sock.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                  "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())

    def need(n):
        nonlocal buf
        while len(buf) < n:
            chunk = sock.recv(65536)
            if not chunk:
                raise EOFError
            buf += chunk
        got, buf = buf[:n], buf[n:]
        return got

    while True:                                  # echo until close
        b0, b1 = need(2)
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack("!H", need(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", need(8))[0]
        mask = need(4)
        data = bytearray(need(n))
        for i in range(n):
            data[i] ^= mask[i & 3]
        length = bytes([n]) if n < 126 else (
            b"\x7e" + struct.pack("!H", n) if n < 65536 else b"\x7f" + struct.pack("!Q", n))
        sock.sendall(bytes([b0]) + length + bytes(data))
        if b0 & 0x0F == 8:
            return


def h1_origin(name, sock):
    """Echo the request head as the body, plus a few special paths."""
    buf = b""
    while True:
        head, buf = read_head(sock, buf)
        log(name, "head", base64.b64encode(head).decode())
        f = fields(head)
        path = head.split(b" ")[1].decode("latin-1")
        path = "/" + path.split("://", 1)[1].split("/", 1)[1] if "://" in path else path
        if "upgrade" in f:
            return websocket(sock, head, buf)
        if "transfer-encoding" in f:             # a streamed upload: hash it
            h, total = 1, 0
            while True:
                while b"\r\n" not in buf:
                    buf += sock.recv(65536)
                size, buf = buf.split(b"\r\n", 1)
                n = int(size, 16)
                while len(buf) < n + 2:
                    chunk = sock.recv(1 << 20)
                    if not chunk:
                        raise EOFError
                    buf += chunk
                h = zlib.adler32(buf[:n], h)
                total += n
                buf = buf[n + 2:]
                if n == 0:
                    break
            reply(sock, ("%d %d" % (total, h)).encode())
        elif path == "/big":
            reply(sock, PATTERN[:BIG])
        elif path == "/until-close":             # delimited by the close alone
            sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"x" * 100000)
            return
        elif path.startswith("/to/"):            # redirect to the URL in the path
            reply(sock, b"", "302 Found", "Location: %s\r\n"
                  % base64.urlsafe_b64decode(path[4:]).decode())
        elif path == "/events":
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                         b"Connection: close\r\n\r\ndata: one\n\ndata: two\n\n")
            return
        else:
            reply(sock, head)


def h2_frame(kind, flags, sid, payload=b""):
    return struct.pack("!I", len(payload))[1:] + bytes([kind, flags]) + \
        struct.pack("!I", sid) + payload


def h2_origin(sock):
    """Just enough HTTP/2. A request without a body gets BIG bytes back, one with a
    body gets the length and Adler-32 of what it sent; so no HPACK decoder is needed."""
    buf = b""

    def need(n):
        nonlocal buf
        while len(buf) < n:
            chunk = sock.recv(1 << 20)
            if not chunk:
                raise EOFError
            buf += chunk
        got, buf = buf[:n], buf[n:]
        return got

    if need(24) != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
        raise EOFError
    sock.sendall(h2_frame(4, 0, 0))
    window, initial = 65535, 65535
    streams, sending = {}, {}                    # uploads; downloads [offset, window]

    def pump():
        nonlocal window
        for sid, state in list(sending.items()):
            while state[0] < BIG and window > 0 and state[1] > 0:
                n = min(16384, BIG - state[0], window, state[1])
                sock.sendall(h2_frame(0, 1 if state[0] + n == BIG else 0, sid,
                                      PATTERN[state[0]:state[0] + n]))
                state[0] += n
                state[1] -= n
                window -= n
            if state[0] == BIG:
                del sending[sid]

    while True:
        h = need(9)
        n, kind, flags = int.from_bytes(h[:3], "big"), h[3], h[4]
        sid = struct.unpack("!I", h[5:])[0] & 0x7FFFFFFF
        payload = need(n)
        if kind == 4 and not flags & 1:
            for i in range(0, n, 6):
                ident, value = struct.unpack("!HI", payload[i:i + 6])
                if ident == 4:
                    for state in sending.values():
                        state[1] += value - initial
                    initial = value
            sock.sendall(h2_frame(4, 1, 0))
        elif kind == 8:
            inc = struct.unpack("!I", payload)[0] & 0x7FFFFFFF
            if sid == 0:
                window += inc
            elif sid in sending:
                sending[sid][1] += inc
        elif kind == 6 and not flags & 1:
            sock.sendall(h2_frame(6, 1, 0, payload))
        elif kind == 1:
            if flags & 1:
                sock.sendall(h2_frame(1, 4, sid, b"\x88"))      # :status 200
                sending[sid] = [0, initial]
            else:
                streams[sid] = [1, 0]
        elif kind == 0:
            streams[sid][0] = zlib.adler32(payload, streams[sid][0])
            streams[sid][1] += n
            if n:
                sock.sendall(h2_frame(8, 0, 0, struct.pack("!I", n)) +
                             h2_frame(8, 0, sid, struct.pack("!I", n)))
            if flags & 1:
                digest, total = streams.pop(sid)
                sock.sendall(h2_frame(1, 4, sid, b"\x88") + h2_frame(
                    0, 1, sid, ("%d %d" % (total, digest)).encode()))
        elif kind == 7:
            return
        pump()


def tls_origin(ctx):
    def handler(name, raw):
        sock = ctx.wrap_socket(raw, server_side=True)
        cert = "cert" if sock.getpeercert() else "no-cert"
        log(name, "tls", "%s %s %s" % (sock.selected_alpn_protocol(), cert,
                                       "resumed" if sock.session_reused else "full"))
        try:
            if sock.selected_alpn_protocol() == "h2":
                h2_origin(sock)
            else:
                h1_origin(name, sock)
        finally:
            try:
                sock.unwrap()                    # close_notify
            except (OSError, ssl.SSLError):
                pass
            sock.close()
    return handler


# --- proxies -------------------------------------------------------------------

def relay(client, upstream, cut=0):
    """Move bytes both ways until either side ends. `cut` stops after that many bytes
    from the upstream, as a proxy that loses its target does."""
    seen = 0
    while True:
        if isinstance(client, ssl.SSLSocket) and client.pending():
            ready = [client]
        else:
            ready, _, _ = select.select([client, upstream], [], [])
        for s in ready:
            data = s.recv(65536)
            if not data:
                return
            if s is upstream:
                if cut:
                    data = data[:cut - seen]
                client.sendall(data)
                seen += len(data)
                if cut and seen >= cut:
                    return
            else:
                upstream.sendall(data)


def tls_proxy(cert, mode="", ask_client_cert=False):
    ctx = context(cert, ["h2", "http/1.1"], ask_client_cert)
    names = threading.local()

    def on_sni(_sock, server_name, _ctx):
        names.sni = server_name
    ctx.sni_callback = on_sni

    def handler(name, raw):
        log(name, "raw")
        if mode == "stall-tls":
            time.sleep(30)
            return
        names.sni = None
        sock = ctx.wrap_socket(raw, server_side=True)
        log(name, "tls", "sni=%s alpn=%s %s %s" % (
            names.sni, sock.selected_alpn_protocol(),
            "cert" if sock.getpeercert() else "no-cert",
            "resumed" if sock.session_reused else "full"))
        try:
            serve(name, sock)
        finally:
            try:
                sock.settimeout(1)
                if mode != "rude":
                    sock.unwrap()                # the proxy signs off cleanly
            except (OSError, ssl.SSLError, ValueError):
                pass
            if mode == "linger":                 # ... and leaves the TCP connection open
                time.sleep(30)
            sock.close()

    def serve(name, sock):
        head, rest = read_head(sock)
        log(name, "head", base64.b64encode(head).decode())
        if rest:
            log(name, "extra", str(len(rest)))
        if mode == "stall-connect":
            time.sleep(30)
            return
        if mode == "trickle":                    # each byte its own TLS record
            for c in b"HTTP/1.1 200 " + b"x" * 200:
                sock.sendall(bytes([c]))
                time.sleep(0.05)
            return
        if mode == "junk":
            sock.sendall(b"\x00\xffnot http at all\x1b[31m\r\n\r\n")
            return
        if mode == "eof":
            return
        if fields(head).get("proxy-authorization") != [AUTH] or mode == "deny":
            reply(sock, b"", "407 Proxy Authentication Required",
                  'Proxy-Authenticate: Basic realm="navi"\r\n')
            return
        verb, target = head.split(b" ")[:2]
        if verb != b"CONNECT":
            # An http target: the head the client sent IS what a test wants to see.
            # Served by the origin code on this same connection, keep-alive included.
            return h1_origin(name, Replay(sock, head + rest))
        host, port = target.decode().rsplit(":", 1)
        upstream = socket.create_connection((host, int(port)))
        try:
            sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            if mode == "stall-inner":
                time.sleep(30)
                return
            # Past the record with the response head, short of the end of the body.
            relay(sock, upstream, 50000 if mode in ("cut", "linger") else 0)
        finally:
            upstream.close()
    return handler


class Replay:
    """A socket whose first bytes have been read already."""

    def __init__(self, sock, data):
        self.sock, self.data = sock, data

    def recv(self, n):
        if self.data:
            got, self.data = self.data[:n], self.data[n:]
            return got
        return self.sock.recv(n)

    def sendall(self, data):
        self.sock.sendall(data)


def plain_proxy(name, sock):
    """A cleartext http proxy for http targets: it answers with the head it read."""
    log(name, "raw")
    if sock.recv(1, socket.MSG_PEEK) == b"\x16":  # a ClientHello
        reply(sock, b"", "400 Bad Request")
        return
    head, rest = read_head(sock)
    if head.startswith(b"CONNECT "):
        log(name, "head", base64.b64encode(head).decode())
        host, port = head.split(b" ")[1].decode().rsplit(":", 1)
        upstream = socket.create_connection((host, int(port)))
        sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        relay(sock, upstream)
        return
    h1_origin(name, Replay(sock, head + rest))


def trickle_wire(name, sock):
    """Forwards to ORIGIN, whose bytes arrive one every 50 ms after the first 8000:
    a TLS record in progress that never quite stops."""
    upstream = socket.create_connection(("127.0.0.1", ports["ORIGIN"]))

    def up():
        try:
            while True:
                data = sock.recv(65536)
                if not data:
                    return
                upstream.sendall(data)
        except OSError:
            pass
    threading.Thread(target=up, daemon=True).start()
    sent = 0
    try:
        while True:
            data = upstream.recv(4096)
            if not data:
                return
            for i in range(len(data)):
                if sent >= 8000:
                    sock.sendall(data[i:i + 1])
                    time.sleep(0.05)
                else:
                    sock.sendall(data[i:i + 1])
                sent += 1
    finally:
        upstream.close()


def main():
    listen("ORIGIN", tls_origin(context("target", ["http/1.1"], True)))
    listen("ORIGIN_H2", tls_origin(context("target", ["h2", "http/1.1"])))
    listen("ORIGIN_BAD", tls_origin(context("wrong-ip")))
    listen("ORIGIN_EXPIRED", tls_origin(context("expired")))
    listen("TRICKLE_WIRE", trickle_wire)
    listen("HTTP", h1_origin)
    listen("PLAIN_PROXY", plain_proxy)
    listen("PROXY", tls_proxy("proxy", ask_client_cert=True))
    for bad in ("expired", "wrong-name", "untrusted-root", "self-signed"):
        listen(bad.upper().replace("-", "_"), tls_proxy(bad))
    for mode in ("stall-tls", "stall-connect", "stall-inner", "trickle", "junk", "eof",
                 "deny", "cut", "linger", "rude"):
        listen(mode.upper().replace("-", "_"), tls_proxy("proxy", mode))
    with open(ENV + ".tmp", "w", encoding="utf-8") as f:
        for name, port in ports.items():
            f.write("export NAVI_HP_%s=%d\n" % (name, port))
    os.replace(ENV + ".tmp", ENV)
    threading.Event().wait()


if __name__ == "__main__":
    main()
