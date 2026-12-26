#!/usr/bin/env python3
"""The recording server behind tests/interop/tls_conformance.sh.

  python3 -I tls_conformance_server.py <pki-dir> <ready-file> <work-dir>

One process, stdlib only. Every case listens on its own ephemeral 127.0.0.1 port
(::1 for the IPv6 cases, which are left out where there is no IPv6 loopback) and serves that case's certificate chain. For every connection it accepts it
records what the client did: the SNI it sent, how the handshake ended, the TLS
alert it raised, whether it resumed a session, and how many application bytes it sent. A client that merely
"raised an error" proves little (a dead port does that too); this record is the
evidence that navi rejected the certificate, and that it did so before sending
anything.

The ready file is written once everything listens, as `name=value` lines:
`port.<case>`, `unix.<case>`, `proxy`, `socks5` and `control`. The control port speaks one
line per connection: `take <case>` waits until that case has a record and no
connection still in progress, then returns and forgets its records; `drain`
does the same for every case, without requiring a record. Replies are one record
per line, tab-separated `key=value` fields, ended by EOF.

TLS runs over memory BIOs with a blocking recv() always pending, rather than over
a wrapped socket. A client that rejects a certificate sends its alert and closes
with some of our flight unread, which resets the connection; Windows then drops
whatever the server had not read yet. Taking bytes off the socket whole, as they
arrive, keeps that window as small as it can be.
"""
import base64
import errno
import hashlib
import os
import re
import socket
import ssl
import sys
import threading
import time
import warnings

SECRET = b"navi-tls-conformance-secret"
CASES = (
    "valid expired not-yet-valid wrong-name wrong-ip self-signed untrusted-root "
    "untrusted-root-omitted missing-intermediate expired-intermediate non-ca-issuer "
    "client-eku bad-signature weak-digest sha1-digest sha1-intermediate weak-key "
    "weak-ca-key cross-sha1 cross-weak-key mtls mtls-wrong-name tls11"
).split()
IP6_CASES = ("valid-ip6", "wrong-ip6")
UNIX_CASES = ("valid", "wrong-name", "expired")
KEYS = {"self-signed": "self-signed.key",   # every other leaf shares server.key
        "weak-key": "weak-key.key"}
CHAINS = {"mtls": "valid", "mtls-wrong-name": "wrong-name", "tls11": "valid"}
MAX_LIFETIME = 900   # seconds; never outlive a suite that was killed uncleanly
TAKE_TIMEOUT = 15

lock = threading.Condition()
records = []           # (case, {field: value}), in order of completion
pending = {}           # case -> connections accepted but not yet recorded
sni_seen = threading.local()


class Recorder:
    """Reports for one connection; it counts as pending until its first report."""

    def __init__(self, case):
        self.case = case
        self.reported = False
        with lock:
            pending[case] = pending.get(case, 0) + 1

    def report(self, **fields):
        with lock:
            records.append((self.case, fields))
            self._settle()

    def finish(self, **fields):
        """Report `fields` unless this connection has already reported."""
        with lock:
            if not self.reported:
                records.append((self.case, fields))
                self._settle()

    def _settle(self):
        if not self.reported:
            self.reported = True
            pending[self.case] -= 1
        lock.notify_all()


def alert_name(err):
    """The alert in an SSLError as `certificate_expired`, or "" if there is none.

    Python spells it SSLV3_ALERT_CERTIFICATE_EXPIRED, TLSV1_ALERT_UNKNOWN_CA or,
    with newer OpenSSL texts, "ssl/tls alert certificate expired".
    """
    text = re.sub(r"[^A-Z0-9]+", "_", str(err.reason or err).upper())
    found = re.search(r"(?:SSLV3|TLSV1|TLSV13|SSL_TLS|TLS)_ALERT_([A-Z0-9_]+)", text)
    return found.group(1).strip("_").lower() if found else ""


class Closed(Exception):
    """The peer ended the TCP connection: "eof" or "reset"."""


class TlsConn:
    def __init__(self, sock, ctx):
        self.sock = sock
        self.inbound = ssl.MemoryBIO()
        self.outbound = ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.inbound, self.outbound, server_side=True)
        self.raw_bytes = 0

    def _flush(self):
        data = self.outbound.read()
        if data:
            try:
                self.sock.sendall(data)
            except OSError:
                pass   # the peer is gone; what it sent first is still worth reading

    def _drive(self, step):
        while True:
            try:
                result = step()
                self._flush()
                return result
            except ssl.SSLWantReadError:
                self._flush()
            except ssl.SSLError:
                self._flush()
                raise
            try:
                data = self.sock.recv(65536)
            except OSError:
                raise Closed("reset")
            if not data:
                raise Closed("eof")
            self.raw_bytes += len(data)
            self.inbound.write(data)

    def handshake(self):
        self._drive(self.tls.do_handshake)

    def read(self):
        return self._drive(lambda: self.tls.read(65536))

    def write(self, data):
        self._drive(lambda: self.tls.write(data))

    def close(self):
        try:
            self.tls.unwrap()
        except (ssl.SSLError, OSError, ValueError):
            pass   # wants the peer's close_notify, which we do not wait for
        self._flush()


def header(head, name):
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == name:
            return value.strip()
    return b""


def respond(conn, head, path):
    """Answer one request. True when the connection stays open for another."""
    if header(head, b"upgrade").lower() == b"websocket":
        digest = hashlib.sha1(header(head, b"sec-websocket-key") +
                              b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
        conn.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                   b"Connection: Upgrade\r\nSec-WebSocket-Accept: " +
                   base64.b64encode(digest) + b"\r\n\r\n")
        conn.read()                              # the client's close frame
        conn.write(b"\x88\x02\x03\xe8")          # close, code 1000
        return False
    keep = path == b"/keep"
    status, extra = b"200 OK", b""
    if path.startswith(b"/redirect?"):
        status, extra = b"302 Found", b"Location: " + path[10:] + b"\r\n"
    conn.write(b"HTTP/1.1 " + status + b"\r\n" + extra + b"Content-Length: 2\r\n" +
               (b"" if keep else b"Connection: close\r\n") + b"\r\nok")
    return keep


def serve_tls(rec, sock, ctx):
    conn = None
    sni_seen.name = None
    try:
        conn = TlsConn(sock, ctx)
        try:
            conn.handshake()
        except ssl.SSLError as err:
            alert = alert_name(err)
            if alert:
                rec.report(hs="alert", alert=alert, sni=sni_seen.name, app=0)
            else:
                rec.report(hs="error", detail=str(err), sni=sni_seen.name, app=0)
            return
        except Closed as err:
            rec.report(hs=str(err), raw=conn.raw_bytes, sni=sni_seen.name, app=0)
            return
        while True:
            head, ended = b"", ""
            try:
                while b"\r\n\r\n" not in head:
                    data = conn.read()
                    if not data:
                        ended = "close_notify"
                        break
                    head += data
            except ssl.SSLError as err:
                ended = alert_name(err) or str(err)
            except Closed as err:
                ended = str(err)
            if ended:
                # Handshake accepted, connection dropped: `finish` records it only
                # when no request was served, or when part of one arrived.
                fields = dict(hs="ok", ended=ended, sni=sni_seen.name, app=len(head),
                              secret=SECRET in head, reused=conn.tls.session_reused,
                              cert=conn.tls.getpeercert(True) is not None)
                rec.report(**fields) if head else rec.finish(**fields)
                return
            path = head.split(b" ", 2)[1]
            rec.report(hs="ok", sni=sni_seen.name, app=len(head), secret=SECRET in head,
                       cert=conn.tls.getpeercert(True) is not None,
                       path=path.decode("latin-1"), reused=conn.tls.session_reused)
            if not respond(conn, head, path):
                return
    except (Closed, OSError, ssl.SSLError):
        pass
    finally:
        rec.finish(hs="error", detail="server error", app=0)
        if conn is not None:
            conn.close()
        sock.close()


def pump(source, sink):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            sink.sendall(data)
    except OSError:
        pass
    try:
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def recv_until(sock, done):
    """Everything received up to the first time `done(data)` holds."""
    data = b""
    while not done(data):
        chunk = sock.recv(65536)
        if not chunk:
            raise Closed("eof")
        data += chunk
    return data


def tunnel(rec, sock, own_ports, target, preamble, accept, refuse):
    """Relay to `target`, which may only be one of this process's own ports."""
    path = target.decode("latin-1")
    port = int(path.rsplit(":", 1)[1])
    if port not in own_ports:
        rec.report(hs="refused", path=path)
        sock.sendall(refuse)
        return
    upstream = socket.create_connection(("127.0.0.1", port))
    try:
        rec.report(hs="tunnel", path=path, app=len(preamble), secret=SECRET in preamble)
        sock.sendall(accept)
        back = threading.Thread(target=pump, args=(upstream, sock), daemon=True)
        back.start()
        pump(sock, upstream)
        back.join()
    finally:
        upstream.close()


def connect_request(rec, sock, own_ports):
    """HTTP CONNECT (RFC 9110 9.3.6)."""
    head = recv_until(sock, lambda d: b"\r\n\r\n" in d)
    verb, target = head.split(b" ", 2)[:2]
    if verb != b"CONNECT":
        raise ValueError("not a CONNECT")
    tunnel(rec, sock, own_ports, target, head,
           b"HTTP/1.1 200 Connection established\r\n\r\n",
           b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")


def socks5_request(rec, sock, own_ports):
    """SOCKS5 CONNECT without authentication (RFC 1928)."""
    greeting = recv_until(sock, lambda d: len(d) >= 2 and len(d) >= 2 + d[1])
    if greeting[0] != 5 or 0 not in greeting[2:]:
        raise ValueError("not a SOCKS5 greeting without authentication")
    sock.sendall(b"\x05\x00")

    def size(d):   # of the whole request, once its address type is known
        return 6 + {1: 4, 4: 16}.get(d[3], 1 + d[4])
    request = recv_until(sock, lambda d: len(d) >= 5 and len(d) >= size(d))
    if request[:3] != b"\x05\x01\x00":
        raise ValueError("not a SOCKS5 CONNECT")
    if request[3] == 1:
        host = socket.inet_ntoa(request[4:8]).encode()
    elif request[3] == 3:
        host = request[5:5 + request[4]]
    else:
        raise ValueError("unexpected SOCKS5 address type")
    port = int.from_bytes(request[-2:], "big")
    tail = b"\x00\x01\x00\x00\x00\x00\x00\x00"
    tunnel(rec, sock, own_ports, b"%s:%d" % (host, port), greeting + request,
           b"\x05\x00" + tail, b"\x05\x02" + tail)


def serve_proxy(rec, sock, arg):
    request, own_ports = arg
    try:
        request(rec, sock, own_ports)
    except (Closed, OSError, ValueError, IndexError):
        pass
    finally:
        rec.finish(hs="error", detail="proxy error")
        sock.close()


def format_record(case, fields):
    def text(value):
        if value is None:
            return ""
        return re.sub(r"[\t\r\n]", " ", str(value).lower() if isinstance(value, bool)
                      else str(value))
    return "\t".join(["case=" + case] + [k + "=" + text(v) for k, v in fields.items()])


def take(case):
    """The settled records of `case` (every case when None), removing them."""
    deadline = time.monotonic() + TAKE_TIMEOUT

    def settled():
        if case is None:
            return not any(pending.values())
        return not pending.get(case) and any(c == case for c, _ in records)

    with lock:
        while not settled() and time.monotonic() < deadline:
            lock.wait(max(0.0, deadline - time.monotonic()))
        if not settled():
            return [format_record(case or "*", {"hs": "missing", "pending":
                                                pending.get(case, 0)})]
        mine = [r for r in records if case is None or r[0] == case]
        records[:] = [r for r in records if not (case is None or r[0] == case)]
    return [format_record(*r) for r in mine]


def serve_control(_rec, sock, _arg):
    with sock:
        line = b""
        while not line.endswith(b"\n"):
            data = sock.recv(4096)
            if not data:
                return
            line += data
        words = line.decode("ascii").split()
        lines = take(words[1]) if words[0] == "take" else take(None)
        sock.sendall("".join(l + "\n" for l in lines).encode("latin-1", "replace"))


def accept_loop(listener, handler, case, arg):
    while True:
        sock, _ = listener.accept()
        # Pending from the moment it is accepted, so `take` cannot miss it.
        rec = Recorder(case) if case else None
        threading.Thread(target=handler, args=(rec, sock, arg), daemon=True).start()


def start(listener, handler, case=None, arg=None):
    threading.Thread(target=accept_loop, args=(listener, handler, case, arg),
                     daemon=True).start()


def loopback_listener():
    """An ephemeral 127.0.0.1 port that nothing holds on ::1 either.

    `localhost` may resolve to ::1 as well, and a connection there has to be
    refused rather than reach an unrelated program. The ::1 socket cannot simply be
    kept bound: macOS then drops the SYN instead of refusing it, and the client
    waits out its connect timeout.
    """
    for _ in range(50):
        listener = socket.create_server(("127.0.0.1", 0), backlog=64)
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as twin:
                twin.bind(("::1", listener.getsockname()[1]))
            return listener
        except OSError as err:
            if err.errno != errno.EADDRINUSE:
                return listener            # no IPv6 loopback on this machine
            listener.close()
    raise SystemExit("no port free on both 127.0.0.1 and ::1")


def ip6_listener():
    """An ephemeral ::1 port, or None on a machine without IPv6 loopback."""
    try:
        return socket.create_server(("::1", 0), family=socket.AF_INET6, backlog=64)
    except OSError:
        return None


def make_context(pki, case):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if case.startswith(("weak-", "sha1-", "cross-", "tls11")):
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")   # or OpenSSL will not serve these
    if case == "tls11":
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    if case.startswith("mtls"):
        # Asked for, not required: the record says whether the client showed one.
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ctx.load_verify_locations(os.path.join(pki, "ca.crt"))
        ctx.load_verify_locations(os.path.join(pki, "int.crt"))
    ctx.load_cert_chain(os.path.join(pki, CHAINS.get(case, case) + ".pem"),
                        os.path.join(pki, KEYS.get(case, "server.key")))

    def on_sni(_obj, name, _ctx):
        sni_seen.name = name
    ctx.sni_callback = on_sni
    return ctx


def main():
    pki, ready, work = sys.argv[1:4]
    watchdog = threading.Timer(MAX_LIFETIME, lambda: os._exit(9))
    watchdog.daemon = True
    watchdog.start()

    lines, own_ports = [], set()
    contexts = {case: make_context(pki, case) for case in CASES + list(IP6_CASES)}
    for case in contexts:
        listener = ip6_listener() if case in IP6_CASES else loopback_listener()
        if listener is None:
            continue
        port = listener.getsockname()[1]
        own_ports.add(port)
        lines.append("port.%s=%d" % (case, port))
        start(listener, serve_tls, case, contexts[case])
    if hasattr(socket, "AF_UNIX") and os.name != "nt":
        for case in UNIX_CASES:
            path = os.path.join(work, case + ".sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(16)
            lines.append("unix.%s=%s" % (case, path))
            start(listener, serve_tls, "unix-" + case, contexts[case])
    for name, request in (("proxy", connect_request), ("socks5", socks5_request)):
        proxy = socket.create_server(("127.0.0.1", 0), backlog=64)
        lines.append("%s=%d" % (name, proxy.getsockname()[1]))
        start(proxy, serve_proxy, name, (request, own_ports))
    control = socket.create_server(("127.0.0.1", 0), backlog=64)
    lines.append("control=%d" % control.getsockname()[1])
    start(control, serve_control)

    with open(ready + ".tmp", "w") as out:
        out.write("\n".join(lines) + "\n")
    os.replace(ready + ".tmp", ready)       # appears complete or not at all
    print("serving with", ssl.OPENSSL_VERSION, flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
