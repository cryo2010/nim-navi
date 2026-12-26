"""The HTTP/3 origin for the duplex `stream()` tests (duplex_*.nim).

The h3 twin of tests/support_duplex.nim, with the same routes: it answers while the
request body is still arriving, or withholds flow control from it, and records what
became of each upload. Caddy cannot play this part, because a reverse proxy or a file
server does neither on demand.

A small HTTP/1.1 listener on the TCP port of the same number carries the Alt-Svc header
the client learns h3 from, and answers /outcome and /release.

Usage: duplex_server.py <certfile> <keyfile> <port>
Prints "listening" on stdout once both sockets are bound.
"""

import asyncio
import os
import ssl
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, StreamReset


class Upload:
    def __init__(self):
        self.attempts = 0
        self.bytes = 0
        self.state = ""
        self.trailers = ""
        self.released = asyncio.Event()

    def begin(self):
        self.attempts += 1
        self.state, self.bytes, self.trailers = "pending", 0, ""

    def finish(self, state, attempt, trailers=""):
        # A redirect re-uses the name: the end of the first request may be seen late, when
        # the second is already under way.
        if self.state == "pending" and attempt == self.attempts:
            self.state, self.trailers = state, trailers


uploads = {}


def upload(name):
    return uploads.setdefault(name, Upload())


def control(route, name):
    u = upload(name)
    if route == "release":
        u.released.set()
    return ("%d %s %d %s" % (u.attempts, u.state, u.bytes, u.trailers)).encode()


# aioquic extends a stream's receive window by itself as data arrives. A stalled stream
# must not get any, which is what makes backpressure reach the client.
extend_window = QuicConnection._write_stream_limits


def write_stream_limits(self, builder, space, stream):
    if stream.stream_id not in getattr(self, "stalled", ()):
        extend_window(self, builder=builder, space=space, stream=stream)


QuicConnection._write_stream_limits = write_stream_limits


class Request:
    def __init__(self, path):
        parts = path.split("/")
        self.parts, self.route, self.name = parts, parts[1], parts[-1]
        self.trailers = []
        self.held = b""         # what a stalled stream sent within its first window
        self.answered = False   # the response has ended
        self.attempt = 0        # which request of this name it is


class Origin(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = None
        self.requests = {}
        self._quic.stalled = set()

    def quic_event_received(self, event):
        if self.h3 is None:
            self.h3 = H3Connection(self._quic)
        if isinstance(event, ConnectionTerminated):
            for r in self.requests.values():
                upload(r.name).finish("aborted", r.attempt)
            return
        if isinstance(event, StreamReset) and event.stream_id in self.requests:
            r = self.requests.pop(event.stream_id)
            upload(r.name).finish("aborted", r.attempt)
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived):
                if e.stream_id in self.requests:
                    self.requests[e.stream_id].trailers = e.headers
                else:
                    self.begin(e.stream_id, dict(e.headers)[b":path"].decode())
            elif isinstance(e, DataReceived):
                self.body(e.stream_id, e.data)
            if getattr(e, "stream_ended", False):
                self.ended(e.stream_id)

    def answer(self, sid, status, *extra):
        self.h3.send_headers(sid, [(b":status", status.encode()), *extra])

    def reply(self, sid, data, end=False):
        self.h3.send_data(sid, data, end)
        if end:
            self.requests[sid].answered = True

    def begin(self, sid, path):
        r = self.requests[sid] = Request(path)
        if r.route in ("words", "whole", "brief", "chat", "quiet", "gone"):
            self.last_words(sid, r.route)
            return
        if r.route in ("outcome", "release"):
            self.answer(sid, "200")
            self.reply(sid, control(r.route, r.name), end=True)
            return
        upload(r.name).begin()
        r.attempt = upload(r.name).attempts
        if r.route == "early":
            self.answer(sid, "200")
            self.reply(sid, b"early", end=True)
        elif r.route == "trailed":
            self.answer(sid, "200")
            self.reply(sid, b"body")
            self.h3.send_headers(sid, [(b"x-sum", b"7")], end_stream=True)
            r.answered = True
        elif r.route == "hop":
            self.redirect(sid, r)
        elif r.route == "stall":
            self._quic.stalled.add(sid)
            self.answer(sid, "200")
            self.reply(sid, b"hi")
            asyncio.ensure_future(self.unstall(sid, upload(r.name)))
        elif r.route == "refuse":      # (without the 103, which aioquic cannot send)
            self._quic.stalled.add(sid)
            self.answer(sid, "413")
            self.reply(sid, b"no", end=True)
        elif r.route == "half":
            self.answer(sid, "413", (b"content-length", b"4"))
            self.reply(sid, b"no")
            self.transmit()
            asyncio.get_running_loop().call_later(0.05, self.hang_up)
        elif r.route == "drop":
            self._quic.close()
        elif r.route not in ("hangup", "hold", "to"):
            self.answer(sid, "200")

    def redirect(self, sid, r):
        self.answer(sid, r.parts[2],
                    (b"location", ("/%s/%s" % (r.parts[3], r.name)).encode()))
        self.reply(sid, b"", end=True)

    def last_words(self, sid, route):
        """The routes of last_words.nim. All but /quiet say what they have to say and end
        the connection: /brief and /chat in the same breath, the others as soon as the
        body is out. /words leaves its response unfinished, /gone takes the server down."""
        kind = b"text/event-stream" if route == "quiet" else b"text/plain"
        self.answer(sid, "200", (b"content-type", kind))
        self.requests[sid].answered = True       # nothing more when the request ends
        if route == "quiet":
            self.reply(sid, b"data: one\n\n")
            return
        delay = 0
        if route == "brief":
            self.reply(sid, b"ok", end=True)
        elif route == "chat":           # WebSocket frames, a ping after each message
            for m in (b"one", b"two", b"three"):
                self.reply(sid, b"\x81" + bytes([len(m)]) + m + b"\x89\x01?")
            self.reply(sid, b"\x88\x02\x03\xe9")          # close, 1001
        else:
            delay = 0.05             # (aioquic paces what it sends)
            for m in (b"one ", b"two ", b"x" * 5000):
                self.reply(sid, m)
            if route != "words":
                self.h3.send_headers(sid, [(b"x-sum", b"7")], end_stream=True)
        self.transmit()
        if delay:
            asyncio.get_running_loop().call_later(delay, self.hang_up, route == "gone")
        else:
            self.hang_up()

    def hang_up(self, leave=False):
        self._quic.close()
        self.transmit()
        if leave:
            os._exit(0)

    async def unstall(self, sid, u):
        await u.released.wait()
        self._quic.stalled.discard(sid)
        if sid in self.requests:
            self.reply(sid, self.requests[sid].held)
        self._quic.send_ping(sid)     # gives the next packet a reason to exist
        self.transmit()

    def body(self, sid, data):
        r = self.requests.get(sid)
        if r is None or not data:
            return
        if r.attempt == upload(r.name).attempts:     # see `finish`
            upload(r.name).bytes += len(data)
        if r.route == "hangup":
            self._quic.close()
        elif r.route == "to" and not r.answered:
            self.redirect(sid, r)
        elif r.route == "stall" and not upload(r.name).released.is_set():
            r.held += data
        elif r.route in ("echo", "stall"):
            self.reply(sid, data)

    def ended(self, sid):
        r = self.requests.get(sid)
        if r is None or r.route in ("outcome", "release", "drop", "half"):
            return
        fields = "".join("%s=%s;" % (k.decode(), v.decode()) for k, v in r.trailers)
        upload(r.name).finish("complete", r.attempt, fields)
        if r.answered or r.route == "hold":
            return
        if r.route == "stall" and not upload(r.name).released.is_set():
            asyncio.ensure_future(self.end_released(sid, upload(r.name)))
            return
        self.finish_reply(sid, r)

    async def end_released(self, sid, u):
        """The end of a stalled request without a body, which nothing else holds back."""
        await u.released.wait()
        if sid in self.requests:
            self.finish_reply(sid, self.requests[sid])
            self.transmit()

    def finish_reply(self, sid, r):
        if r.route in ("echo", "stall") and r.trailers:
            self.h3.send_headers(
                sid, [(b"x-echo-" + k, v) for k, v in r.trailers], end_stream=True)
            r.answered = True
        elif r.route == "sink":
            self.reply(sid, str(upload(r.name).bytes).encode(), end=True)
        else:
            self.reply(sid, b"", end=True)


async def bootstrap(reader, writer, port):
    """One HTTP/1.1 connection of the Alt-Svc listener."""
    try:
        while True:
            head = (await reader.readuntil(b"\r\n\r\n")).decode()
            parts = head.split(" ")[1].split("/")
            body = control(parts[1], parts[-1])
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n"
                         b'alt-svc: h3=":%d"; ma=3600\r\n\r\n%s' % (len(body), port, body))
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()


async def main(certfile, keyfile, port):
    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    config.load_cert_chain(certfile, keyfile)
    await serve("127.0.0.1", port, configuration=config, create_protocol=Origin)
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain(certfile, keyfile)
    await asyncio.start_server(lambda r, w: bootstrap(r, w, port), "127.0.0.1", port, ssl=tls)
    print("listening", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], int(sys.argv[3])))
