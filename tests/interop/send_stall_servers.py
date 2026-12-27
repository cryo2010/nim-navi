#!/usr/bin/env python3
"""Origins (and a TLS proxy) that stop reading, or read slowly, for send_stall.sh.

    send_stall_servers.py <cert> <key> <base port> <accept log>

    base + 0/1  cleartext: stall / slow       base + 2/3  TLS: stall / slow
    base + 4/5  TLS, h2 WebSocket: stall / slow
    base + 6    an https:// CONNECT proxy to any of them

A `stall` origin answers a request without a body, so that a connection can get into the
client's pool, and reads nothing more once one with a body or a WebSocket frame arrives.
A `slow` one reads the first SLOW bytes of it a little at a time, which takes longer than
the client's read timeout, then the rest at once, and answers. TLS origins speak h2 when
offered it, with windows too large to matter: the point is the socket, not flow control.
A WebSocket peer answers with the list of the frames it understood.
"""
import socket
import ssl
import struct
import sys
import threading
import time

cert, key, base, log = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
# Not slower: a receiver announces new room in steps (about 260 KB on macOS with the buffer
# set in `serve`, more with a larger one), and between two of them the sender cannot tell a
# slow reader from a stalled one.
SLOW, STEP, PAUSE = 4_500_000, 64_000, 0.04
held = []            # a closed connection would end the client's write for it


def ctx(alpn):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(cert, key)
    c.set_alpn_protocols(alpn)
    return c


class Peer:
    def __init__(self, sock, slow):
        self.sock, self.slow, self.buf, self.taken = sock, slow, bytearray(), 0

    def need(self, n):
        while len(self.buf) < n:
            self.more()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def more(self, body=False):
        if body and not self.slow:
            held.append(self.sock)
            threading.Event().wait()
        slowly = body and self.taken < SLOW
        data = self.sock.recv(STEP if slowly else 1 << 18)
        if not data:
            raise EOFError
        if slowly:       # a TLS read returns one record, whatever was asked for
            time.sleep(PAUSE * len(data) / STEP)
        if body:
            self.taken += len(data)
        self.buf += data

    def body(self, n):
        while len(self.buf) < n:
            self.more(body=True)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


def ws_frames(read, send):
    """Read masked frames until a text frame "end", then say what arrived."""
    seen = []
    while True:
        b0, b1 = read(2)
        n = b1 & 127
        if n == 126:
            n = struct.unpack(">H", read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", read(8))[0]
        mask = read(4)
        data = read(n)
        if n < 100:
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
            seen.append("%x:%s" % (b0, data.decode("latin1")))
        else:
            seen.append("%x:%d" % (b0, n))
        if seen[-1].endswith(":end"):
            reply = ",".join(seen).encode()
            send(bytes([0x81, len(reply)]) + reply)
            seen = []


def h1(p):
    while True:
        while b"\r\n\r\n" not in p.buf:
            p.more()
        head = p.need(p.buf.index(b"\r\n\r\n") + 4)[:-4]
        fields = dict(l.lower().split(b": ", 1) for l in head.split(b"\r\n")[1:])
        if b"upgrade" in fields:
            import base64, hashlib
            k = [l.split(b": ", 1)[1] for l in head.split(b"\r\n")
                 if l.lower().startswith(b"sec-websocket-key")][0]
            accept = base64.b64encode(hashlib.sha1(
                k + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            p.sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                           b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept +
                           b"\r\n\r\n")
            ws_frames(p.body, p.sock.sendall)
        n = int(fields.get(b"content-length", b"0"))
        p.body(n) if n else None
        p.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def frame(kind, flags, sid, data=b""):
    return struct.pack(">I", len(data))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + data


def h2(p, tunnel):
    p.need(24)
    big = 2 ** 31 - 1
    p.sock.sendall(frame(4, 0, 0, struct.pack(">HIHI", 4, big, 8, 1)) +
                   frame(8, 0, 0, struct.pack(">I", big - 65535)))
    read, tun = p.need, bytearray()

    def next_frame():
        h = read(9)
        n, kind, flags = int.from_bytes(h[:3], "big"), h[3], h[4]
        return kind, flags, int.from_bytes(h[5:9], "big"), read(n)

    def tunnel_read(n):
        nonlocal tun
        while len(tun) < n:
            kind, _, _, data = next_frame()
            if kind == 0:
                tun += data
        out = bytes(tun[:n])
        del tun[:n]
        return out

    while True:
        kind, flags, sid, data = next_frame()
        if kind == 4 and not flags & 1:
            p.sock.sendall(frame(4, 1, 0))
        elif kind == 1 and tunnel:
            p.sock.sendall(frame(1, 4, sid, b"\x88"))
            read = p.body
            ws_frames(tunnel_read, lambda d: p.sock.sendall(frame(0, 0, sid, d)))
        elif kind == 1 and not flags & 1:
            read = p.body
        if kind in (0, 1) and flags & 1:
            read = p.need
            p.sock.sendall(frame(1, 5, sid, b"\x88"))


def proxy(sock):
    head = b""
    while b"\r\n\r\n" not in head:
        head += sock.recv(1)
    host, port = head.split()[1].decode().rsplit(":", 1)
    up = socket.create_connection((host, int(port)))
    # With a large one, Linux would leave the proxy itself waiting, and not reading, for
    # as long as the origin takes to work through a third of it.
    up.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
    sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")

    def pump(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        for s in (up, sock):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    threading.Thread(target=pump, args=(up, sock), daemon=True).start()
    pump(sock, up)


def serve(port, handler):
    srv = socket.create_server(("127.0.0.1", port), backlog=32)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)     # accepted ones inherit it

    def one(raw):
        try:
            handler(raw)
        except (OSError, EOFError):
            pass
    while True:
        raw, _ = srv.accept()
        with open(log, "a") as f:
            f.write("%d\n" % (port - base))
        threading.Thread(target=one, args=(raw,), daemon=True).start()


def origin(slow, tls, tunnel=False):
    c = ctx(["h2"] if tunnel else ["h2", "http/1.1"]) if tls else None

    def handle(raw):
        s = c.wrap_socket(raw, server_side=True) if c else raw
        p = Peer(s, slow)
        if c and s.selected_alpn_protocol() == "h2":
            h2(p, tunnel)
        else:
            h1(p)
    return handle


plan = [origin(False, False), origin(True, False), origin(False, True), origin(True, True),
        origin(False, True, True), origin(True, True, True)]
pc = ctx(["http/1.1"])
plan.append(lambda raw: proxy(pc.wrap_socket(raw, server_side=True)))
for i, h in enumerate(plan):
    threading.Thread(target=serve, args=(base + i, h), daemon=True).start()
time.sleep(0.3)
print("ready", flush=True)
threading.Event().wait()
