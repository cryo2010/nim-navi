"""An HTTP/3 origin for hostile_test.nim that does what the path says, and what it should
not, and logs what it gets.

    /ok           answers "ok" once the request is complete
    /early/<status>  answers at once and completely, whatever comes of the request
    /stop         the same, and refuses the rest of the body (STOP_SENDING)
    /cut          the same, and resets its half of the stream 20 ms later
    /begun/<what> resets its half of the stream 20 ms after an "interim" response, or after
                  the "head" of the final one
    /hole         answers after 50 ms, and loses all that the client sends for 300 ms
    /refuse       refuses the body (STOP_SENDING) and never answers
    /give/<bytes> answers with a body of that size
    /drip         answers with a body that never ends, 1000 bytes every 20 ms
    /hints/<n>    <n> interim responses of 4 KB each, then the answer
    /fat/<where>  a section of 200 KB as the "head", an "interim" response, or the "tail"
    /fields/<n>   answers with <n> header fields that count 1037 bytes each, and "ok"
    /short        promises 10 bytes, and 50 ms later sends 5 and the end of the stream
    /fatal/<kind> does something a client must close the connection for, in the datagram
                  that also has the "answer", or the headers and a part of the "body"
    /die          closes the connection instead of answering
    /tardy        answers "ok" 300 ms after the request, and has it acknowledged
    /reset/<code> resets the stream instead of answering
    /hang/<status> the first time, as soon as the head is in: a redirect to /ok, a Digest
                  challenge or just the status, with a body that never ends. Then "ok"
    /later/<status> the same, but the body ends after 20 ms
    /bad/<how>    what is no HTTP response, see `bad`
    /spoil/<when> the same, and "here" or "later" what is no QPACK either
    /odd          fields and trailers that nghttp3 would drop, though they are not wrong
    /field/<n>    answers with a field value of <n> bytes, and /late/<n> does 300 ms later
    /name/<n>     answers with a field name of <n> bytes
    /tail/<n>     answers "ok" with a trailer of <n> bytes, all at once
    /unset/<which>  resets its "control", "encoder" or "decoder" stream, and never answers
    /stub/<how>   ends a stream of its own ("end" or "reset"), and answers 50 ms later
    /torn/<how>   answers with a part of the body, and 50 ms later resets the stream ("reset")
                  or closes the connection ("die")
    /glut         does the same 200 ms later, and without the 50 ms
    /much         accepts a WebSocket and sends 4 MB of messages on it
    /where        answers with its port
    /clear        answers "ok" and withdraws h3 (Alt-Svc)
    /moved/<port> answers "ok" and says that h3 is on <port> from now on

A WebSocket (Extended CONNECT) is never answered on /never. On /broken it is accepted, and
the same datagram has a message and a frame that a client must close the connection for. On
/chat it is accepted, and gets a close frame at once.

The log has `open <path>` for each request, then `complete <path> <bytes>` or
`reset <path>`, and `foreign <path>` if a request body has a byte in it that is no "b".
`joined` and `left` are for each connection, and `gone <path>` tells that the client wants
no more of an answer.

The origin is on <port>. A relay that loses datagrams is in front of it on <port> + 2 (only
what /hole wants lost) and <port> + 3 (every eighth, in both directions). The one on <port>
+ 5 loses nothing, but takes a millisecond for each datagram of the client. The origin on
<port> + 4 sends a GOAWAY after each handshake. Those on <port> + 6 and + 7
ignore that the client gives a request up. The first allows five on a connection, never more,
the other as many as one likes. The one on <port> + 8 drops a connection that was idle for a
second, and the one on <port> + 9 says nothing after the handshake. Nothing at all comes
from <port> + 10. The origin on <port> + 11 allows no request, and that on <port> + 12 ends
its control stream with the byte that says what it is. The one on <port> + 13 has two streams
that get no further than half their type. <port> + 1 is http/1.1 over TCP, which
answers "tcp", but to /busy that it is, and that h3 is on <port> + 9.
Usage: hostile_origin.py <port> <cert> <key>"""
import asyncio
import functools
import os
import random
import socket
import ssl
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection, encode_frame
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import (
    ConnectionTerminated,
    ProtocolNegotiated,
    StopSendingReceived,
    StreamReset,
)

lossless_again = 0.0    # until then the relay loses everything from the client


def say(*what):
    print(*what, flush=True)


def after(seconds, work, *args):
    asyncio.get_running_loop().call_later(seconds, work, *args)


def fields(status, more):
    """A QPACK field section without references to the dynamic table (RFC 9204 4.5)."""
    def number(value, prefix, flags):
        if value < (1 << prefix) - 1:
            return bytes([flags | value])
        out, value = [flags | (1 << prefix) - 1], value - ((1 << prefix) - 1)
        while value >= 128:
            out.append(value % 128 | 128)
            value //= 128
        return bytes(out + [value])

    static = {None: b"", 103: b"\xd8", 200: b"\xd9"}
    return b"\0\0" + static[status] + b"".join(
        number(len(k), 3, 0x20) + k + number(len(v), 7, 0) + v for k, v in more)


class Origin(QuicConnectionProtocol):
    http = H3Connection
    h3 = None
    unwilling = False

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.paths = {}
        self.got = {}
        self.over = set()         # the streams whose answer nobody wants any more
        say("joined")

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.h3 = self.http(self._quic)
            if self.unwilling:
                self.raw(self.h3._local_control_stream_id, 0x7, b"\0")    # GOAWAY
        elif isinstance(event, StreamReset) and \
                self.got.pop(event.stream_id, None) is not None:
            say("reset", self.paths[event.stream_id])
        elif isinstance(event, StopSendingReceived):
            self.over.add(event.stream_id)
            say("gone", self.paths.get(event.stream_id))
        elif isinstance(event, ConnectionTerminated):
            self.over.update(self.paths)
            say("left")
            say("told %x" % event.error_code)
        if self.h3 is None:
            return
        for e in self.h3.handle_event(event):
            sid = e.stream_id
            if isinstance(e, HeadersReceived) and dict(e.headers).get(b":method") == b"CONNECT":
                self.tunnel(sid, dict(e.headers)[b":path"].decode())
            elif isinstance(e, HeadersReceived) and b":path" in dict(e.headers):
                self.paths[sid] = dict(e.headers)[b":path"].decode()
                self.got[sid] = 0
                say("open", self.paths[sid])
                self.start(sid, *self.paths[sid].split("/")[1:])
            elif isinstance(e, DataReceived) and sid in self.paths:
                if sid in self.got:
                    self.got[sid] += len(e.data)
                if e.data.count(b"b") != len(e.data):
                    say("foreign", self.paths[sid])
            if getattr(e, "stream_ended", False) and self.got.get(sid) is not None:
                say("complete", self.paths[sid], self.got.pop(sid))
                if self.paths[sid] == "/ok":
                    self.answer(sid)

    def tunnel(self, sid, path):
        say("open", path)
        if path == "/never":
            return
        if path == "/die":
            self.close(0x100)
            return
        if path.startswith("/reset/"):
            self._quic.reset_stream(sid, int(path[7:], 16))
            self.transmit()
            return
        if path == "/bad":
            self.raw(sid, 0x1, fields(200, [(b"x-a", b"b\0c")]))
            return
        self.h3.send_headers(sid, [(b":status", b"200")])
        if path == "/broken":
            self.h3.send_data(sid, b"\x81\x05hello", end_stream=False)
            self._quic.send_stream_data(self.h3._local_encoder_stream_id, b"", True)
            self.transmit()
        elif path == "/much":
            for _ in range(256):
                self.h3.send_data(sid, b"\x82\x7e\x40\x00" + b"x" * 16384, end_stream=False)
            self.transmit()
        else:
            self.h3.send_data(sid, b"\x88\x02\x03\xe8", end_stream=False)
            self.transmit()

    def answer(self, sid, status="200", more=(), body=b"ok"):
        self.h3.send_headers(sid, [(b":status", status.encode()), *more])
        self.h3.send_data(sid, body, end_stream=True)
        self.transmit()

    def start(self, sid, what, arg="200"):
        global lossless_again
        if what == "hole":
            lossless_again = asyncio.get_running_loop().time() + 0.3
            after(0.05, self.answer, sid)
        elif what in ("early", "stop", "cut"):
            self.answer(sid, arg)
            if what == "stop":
                self._quic.stop_stream(sid, 0x100)
            elif what == "cut":
                after(0.02, self.cut, sid)
            self.transmit()

        elif what == "begun":
            arg = arg.split("?")[0]
            self.raw(sid, 0x1, fields(103 if arg == "interim" else 200, [(b"x-a", b"b")]))
            after(0.02, self.reset, sid)
        elif what == "refuse":
            self._quic.stop_stream(sid, 0x100)
            self.transmit()
        elif what == "drip":
            self.h3.send_headers(sid, [(b":status", b"200")])
            self.drip(sid)
        elif what == "hints":
            for _ in range(int(arg)):
                self.raw(sid, 0x1, fields(103, [(b"set-cookie", b"evil=1")] +
                                          [(b"x-early", b"f" * 1000)] * 4))
            self.answer(sid)
        elif what == "fat":
            section = [(b"x-%d" % i, b"f" * 1000) for i in range(200)]
            if arg == "interim":
                self.raw(sid, 0x1, fields(103, section))
            self.raw(sid, 0x1, fields(200, section if arg == "head" else []))
            self.raw(sid, 0x0, b"ok")
            self.raw(sid, 0x1, fields(None, section if arg == "tail" else []), True)
        elif what == "fields":
            self.raw(sid, 0x1, fields(200, [(b"x-%03d" % i, b"f" * 1000)
                                            for i in range(int(arg))]))
            self.raw(sid, 0x0, b"ok", True)
        elif what == "short":
            self.h3.send_headers(sid, [(b":status", b"200"), (b"content-length", b"10")])
            self.transmit()
            after(0.05, self.raw, sid, 0x0, b"short", True)
        elif what == "fatal":
            self._quic.send_stream_data(self.h3._local_encoder_stream_id, b"", True)
            self._quic.send_stream_data(sid, encode_frame(0x1, fields(200, [])) +
                                        encode_frame(0x0, b"ok"), arg == "answer")
            self.transmit()
        elif what == "bad":
            self.bad(sid, arg)
        elif what == "spoil":       # not HTTP, and then no QPACK either: a dynamic reference
            if arg == "later":
                self.raw(sid, 0x1, fields(200, [(b"x-a", b"b\0c")]))
                self.raw(sid, 0x1, b"\0\0\x80")
            else:
                self.raw(sid, 0x1, fields(200, [(b"connection", b"close")]) + b"\x80")
        elif what == "odd":
            self.raw(sid, 0x1, fields(200, [(b"x-a", b"1"), (b"x-a", b" 2\t"), (b"x(a)", b"3"),
                                            (b"x-a", b"\x01"), (b"x-a", b"4 ")]))
            self.raw(sid, 0x0, b"ok")
            self.raw(sid, 0x1, fields(None, [(b"x-t", b"5 "), (b"x-t", b"6"), (b"x-t", b"7 ")]), True)
        elif what in ("field", "late", "name"):
            def answer():
                field = (b"n" * int(arg), b"") if what == "name" else (b"x-a", b"f" * int(arg))
                self.raw(sid, 0x1, fields(200, [field]))
                self.raw(sid, 0x0, b"ok", True)
                say("sent", self.paths[sid])
            if what == "late":
                after(0.3, answer)
            else:
                answer()
        elif what == "tail":
            self._quic.send_stream_data(sid, b"".join(
                encode_frame(kind, payload) for kind, payload in [
                    (0x1, fields(200, [])), (0x0, b"ok"),
                    (0x1, fields(None, [(b"x-t", b"f" * int(arg))]))]), True)
            self.transmit()
        elif what == "unset":
            self.reset(getattr(self.h3, "_local_%s_stream_id" % arg))
        elif what == "stub":
            if arg == "reset":
                self.reset(self.h3._local_decoder_stream_id)
            else:
                self._quic.send_stream_data(self.h3._local_encoder_stream_id, b"", True)
                self.transmit()
            after(0.05, self.raw, sid, 0x1, fields(200, []))    # aioquic would not any more
            after(0.06, self.raw, sid, 0x0, b"ok", True)
        elif what == "torn":                # a response, and then its end
            self.h3.send_headers(sid, [(b":status", b"200")])
            self.h3.send_data(sid, b"part", end_stream=False)
            self.transmit()
            if arg == "die":
                after(0.05, self.close, 0x100)
            else:
                after(0.05, self.reset, sid)
        elif what == "glut":
            def glut():
                self.raw(sid, 0x1, fields(200, []))
                self.raw(sid, 0x0, b"part")
                self.reset(sid)
            after(0.2, glut)
        elif what == "die":
            self.close(0x100)
        elif what == "tardy":
            after(0.3, self.answer, sid)
        elif what == "reset":
            self._quic.reset_stream(sid, int(arg, 16))
            self.transmit()
        elif what == "where":
            self.answer(sid, body=b"%d" % self._transport.get_extra_info("sockname")[1])
        elif what == "clear":
            self.answer(sid, more=[(b"alt-svc", b"clear")])
        elif what == "moved":
            self.answer(sid, more=[(b"alt-svc", b'h3=":%s"' % arg.encode())])
        elif what in ("hang", "later"):
            if list(self.paths.values()).count(self.paths[sid]) > 1:
                self.answer(sid)
                return
            more = {"302": (b"location", b"/ok"), "303": (b"location", b"/ok"), "401":
                    (b"www-authenticate", b'Digest realm="r", nonce="n"')}
            self.h3.send_headers(sid, [(b":status", arg.encode())] +
                                 ([more[arg]] if arg in more else []))
            self.h3.send_data(sid, b"bo", end_stream=False)
            self.transmit()
            if what == "later":
                after(0.02, self.raw, sid, 0x0, b"dy", True)
        elif what == "give":
            self.h3.send_headers(sid, [(b":status", b"200")])
            self.h3.send_data(sid, b"x" * int(arg), end_stream=True)
            self.transmit()

    def bad(self, sid, how):
        """What is no HTTP response (RFC 9114 4.1.2)."""
        if how == "empty":
            self._quic.send_stream_data(sid, b"", True)
            self.transmit()
            return
        more = {
            "nul": [(b"x-a", b"b\0c")],
            "open": [(b"x-a", b"b\0c")],
            "crlf": [(b"x-a", b"b\r\nx-b: c")],
            "name": [(b"x a", b"b")],
            "unnamed": [(b"", b"b")],
            "upper": [(b"X-A", b"b")],
            "hop": [(b"connection", b"close")],
            "lengths": [(b"content-length", b"1"), (b"content-length", b"2")],
            "long": [(b"content-length", b"1")],
        }.get(how, [])
        if how == "status":
            self.raw(sid, 0x1, fields(None, [(b"x-a", b"b")]))
        else:
            self.raw(sid, 0x1, fields(200, [(b"x-first", b"a")] + more))
        if how == "open":
            return
        self.raw(sid, 0x0, b"ok")
        self.raw(sid, 0x1, fields(None, {
            "tail": [(b"x-a", b"b\nc")],
            "pseudo": [(b":status", b"200")],
        }.get(how, [])), True)

    def raw(self, sid, kind, payload, end=False):
        """Send a frame that aioquic would refuse to, or cannot encode."""
        self._quic.send_stream_data(sid, encode_frame(kind, payload), end)
        self.transmit()

    def drip(self, sid):
        if sid not in self.over:
            self.h3.send_data(sid, b"x" * 1000, end_stream=False)
            self.transmit()
            after(0.02, self.drip, sid)

    def cut(self, sid):
        if sid in self.got:        # else it is over already
            self.reset(sid)

    def reset(self, sid):
        self._quic.reset_stream(sid, 0x100)
        self.transmit()


class Unwilling(Origin):
    """Wants no requests, and says so as soon as it can."""
    unwilling = True


class Mute(QuicConnectionProtocol):
    """Completes the handshake, and that is all."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        say("joined")

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            say("left")


class Stingy(Origin):
    """Allows five requests, and does not end those that were given up."""
    allowed = 5

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        limit = self._quic._local_max_streams_bidi
        limit.value = self.allowed
        limit.__class__ = type("Fixed", (type(limit),),
                               {"value": property(lambda _: self.allowed, lambda _, more: None)})
        self._quic.stingy = True


class Full(Stingy):
    """Allows no request at all."""
    allowed = 0


class Headless(Origin):
    """Has a control stream that ends right behind its type (RFC 9114 6.2.1)."""

    class http(H3Connection):
        def _init_connection(self):
            control = self._create_uni_stream(0)
            self._quic.send_stream_data(control, b"", True)
            self._local_encoder_stream_id = self._create_uni_stream(2)
            self._local_decoder_stream_id = self._create_uni_stream(3)


class Vague(Origin):
    """Never says what its encoder and decoder streams are, only the start of it."""

    class http(H3Connection):
        def _create_uni_stream(self, stream_type):
            if stream_type == 0:
                return super()._create_uni_stream(stream_type)
            stream_id = self._quic.get_next_available_stream_id(is_unidirectional=True)
            self._quic.send_stream_data(stream_id, b"\x40")
            return stream_id


class Careless(Stingy):
    """Does not end the requests that were given up, and allows any number of them."""
    allowed = 1 << 20


handle_stop_sending = QuicConnection._handle_stop_sending_frame


def heed_stop_sending(quic, context, frame_type, buf):
    if hasattr(quic, "stingy"):
        buf.pull_uint_var()
        buf.pull_uint_var()
    else:
        handle_stop_sending(quic, context, frame_type, buf)


QuicConnection._handle_stop_sending_frame = heed_stop_sending


class SlowRelay(asyncio.DatagramProtocol):
    """Passes one datagram of the client on each millisecond, however many it sends."""

    def __init__(self, origin):
        self.origin, self.backs, self.free_at = origin, {}, 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, client):
        if client not in self.backs:
            self.backs[client] = back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            back.setblocking(False)
            back.connect(self.origin)
            asyncio.get_running_loop().add_reader(back, self.answered, back, client)
        loop = asyncio.get_running_loop()
        self.free_at = max(self.free_at, loop.time()) + 0.001
        loop.call_at(self.free_at, self.backs[client].send, data)

    def answered(self, back, client):
        self.transport.sendto(back.recv(65536), client)


class Relay(asyncio.DatagramProtocol):
    """Passes datagrams between each client and the origin, but for those it loses."""

    class Back(asyncio.DatagramProtocol):
        def __init__(self, relay, client):
            self.relay, self.client = relay, client

        def datagram_received(self, data, _):
            if not self.relay.loses():
                self.relay.transport.sendto(data, self.client)

    def __init__(self, origin, share):
        self.origin, self.share = origin, share
        self.random = random.Random(483)
        self.clients = {}
        self.turn = asyncio.Lock()

    def connection_made(self, transport):
        self.transport = transport

    def loses(self):
        return self.random.random() < self.share

    def datagram_received(self, data, client):
        asyncio.ensure_future(self.forward(data, client))

    async def forward(self, data, client):
        if client not in self.clients:
            self.clients[client] = asyncio.ensure_future(
                asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: self.Back(self, client), remote_addr=self.origin))
        back, _ = await asyncio.shield(self.clients[client])
        if self.share:
            if not self.loses():
                back.sendto(data)
            return
        # One after the other: the origin has read a datagram, and may have asked for what
        # follows to be lost, before the next one gets to it.
        async with self.turn:
            if asyncio.get_running_loop().time() >= lossless_again:
                back.sendto(data)
                await asyncio.sleep(0.001)


async def answer_tcp(port, reader, writer):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        what = head.decode().split(" ", 2)[:2]
        say("tcp", *what)
        status = b"200 OK"
        if what[1] == "/busy":
            status = b'503 Busy\r\nRetry-After: 1\r\nAlt-Svc: h3=":%d"' % (port + 9)
        writer.write(b"HTTP/1.1 " + status +
                     b"\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntcp")
        await writer.drain()
        await reader.read()
    except (OSError, asyncio.IncompleteReadError):
        pass
    writer.close()


async def main(port, cert, key):
    port = int(port)
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(cert, key)
    await serve("127.0.0.1", port, configuration=config, create_protocol=Origin)
    loop = asyncio.get_running_loop()
    for at, share in ((port + 2, 0), (port + 3, 1 / 8)):
        await loop.create_datagram_endpoint(
            lambda share=share: Relay(("127.0.0.1", port), share), local_addr=("127.0.0.1", at))
    await serve("127.0.0.1", port + 4, configuration=config, create_protocol=Unwilling)
    await serve("127.0.0.1", port + 6, configuration=config, create_protocol=Stingy)
    await serve("127.0.0.1", port + 7, configuration=config, create_protocol=Careless)
    hasty = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN, idle_timeout=1.0)
    hasty.load_cert_chain(cert, key)
    await serve("127.0.0.1", port + 8, configuration=hasty, create_protocol=Origin)
    await serve("127.0.0.1", port + 9, configuration=config, create_protocol=Mute)
    await loop.create_datagram_endpoint(asyncio.DatagramProtocol,
                                        local_addr=("127.0.0.1", port + 10))
    await serve("127.0.0.1", port + 11, configuration=config, create_protocol=Full)
    await serve("127.0.0.1", port + 12, configuration=config, create_protocol=Headless)
    await serve("127.0.0.1", port + 13, configuration=config, create_protocol=Vague)
    await loop.create_datagram_endpoint(lambda: SlowRelay(("127.0.0.1", port)),
                                        local_addr=("127.0.0.1", port + 5))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    await asyncio.start_server(functools.partial(answer_tcp, port), "127.0.0.1", port + 1, ssl=tls)
    say("pid", os.getpid())
    say("listening")
    await asyncio.Event().wait()


asyncio.run(main(*sys.argv[1:]))
