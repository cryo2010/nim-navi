"""An HTTP/2 server (TLS, no dependencies) for h2_mux.nim. argv: cert key port log

POST /early    answers in full while the body is still coming, stops reading, and resets
               the connection half a second later.
/refuse        refuses the stream on the first connection that asks, else 200.
/last          200, with a GOAWAY that lets the streams under way finish.
/hold          is never answered.
CONNECT        accepts a WebSocket (RFC 8441) and reads nothing until the file <log>.reads exists.
Appends one line to the log for each request it processes, and for each closed connection.
"""
import os
import socket
import ssl
import struct
import sys
import threading
import time

cert, key, port, log = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
DATA, HEADERS, RST, SETTINGS, PING, GOAWAY, WINDOW = 0, 1, 3, 4, 6, 7, 8
END_STREAM, ACK, END_HEADERS = 1, 1, 4
STATUS_200 = b"\x88"
WIDE = 1 << 30

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.set_alpn_protocols(["h2"])
refuser = []                             # the connection that refuses
lock = threading.Lock()


def note(*words):
    with lock, open(log, "a") as f:
        f.write(" ".join(words) + "\n")


def frame(kind, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + payload


def path_of(block):
    """The request path, Huffman coded or not, told by its length and its first letters."""
    for name, coded in PATHS.items():
        if name in block or coded in block:
            return name.decode()
    return "websocket"


def huffman(text):
    codes = {"/": ("011000", 0), "a": ("00011", 0), "d": ("100100", 0), "e": ("00101", 0),
             "f": ("100101", 0), "h": ("100111", 0), "l": ("101000", 0), "o": ("00111", 0),
             "r": ("101100", 0), "s": ("01000", 0), "t": ("01001", 0), "u": ("101101", 0),
             "y": ("1111010", 0)}
    bits = "".join(codes[c][0] for c in text)
    bits += "1" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


PATHS = {p.encode(): huffman(p) for p in ("/early", "/refuse", "/last", "/hold")}


def serve(raw):
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
        buf = bytearray()

        def need(n):
            while len(buf) < n:
                got = conn.recv(1 << 16)
                if not got:
                    raise EOFError
                buf.extend(got)
            out = bytes(buf[:n])
            del buf[:n]
            return out

        need(24)
        conn.sendall(frame(SETTINGS, 0, 0, struct.pack(">HIHI", 4, WIDE, 8, 1)) +
                     frame(WINDOW, 0, 0, struct.pack(">I", WIDE)))
        early = None
        while True:
            head = need(9)
            kind, flags, sid = head[3], head[4], int.from_bytes(head[5:9], "big")
            payload = need(int.from_bytes(head[:3], "big"))
            if kind == SETTINGS and not flags & ACK:
                conn.sendall(frame(SETTINGS, ACK, 0))
            elif kind == PING and not flags & ACK:
                conn.sendall(frame(PING, ACK, 0, payload))
            elif kind == HEADERS:
                path = path_of(payload)
                if path == "/refuse" and not refuser:
                    refuser.append(conn)
                if path == "/refuse" and refuser[0] is conn:
                    conn.sendall(frame(RST, 0, sid, struct.pack(">I", 7)))
                    continue
                note("processed", path)
                if path == "/early":
                    early = sid
                elif path == "websocket":
                    conn.sendall(frame(HEADERS, END_HEADERS, sid, STATUS_200))
                    while not os.path.exists(log + ".reads"):
                        time.sleep(0.01)
                    while conn.recv(1 << 16):
                        pass
                    raise EOFError
                elif path != "/hold":
                    conn.sendall(frame(HEADERS, END_HEADERS | END_STREAM, sid, STATUS_200))
                    if path == "/last":
                        conn.sendall(frame(GOAWAY, 0, 0, struct.pack(">II", sid, 0)))
            elif kind == DATA and sid == early:
                conn.sendall(frame(HEADERS, END_HEADERS, sid, STATUS_200) +
                             frame(DATA, END_STREAM, sid, b"early"))
                time.sleep(0.5)
                raw_linger = struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, raw_linger)
                conn.close()
                return
    except (EOFError, OSError):
        note("closed")


listener = socket.create_server(("127.0.0.1", port), backlog=64)
print("ready", flush=True)
while True:
    client, _ = listener.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
