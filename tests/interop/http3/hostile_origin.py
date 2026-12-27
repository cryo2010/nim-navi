"""An HTTP/3 origin for hostile_test.nim that does what the path says, and what it should
not, and logs what it gets.

    /ok           answers "ok" once the request is complete
    /early/<status>  answers at once and completely, whatever comes of the request
    /stop         the same, and refuses the rest of the body (STOP_SENDING)
    /cut          the same, and resets its half of the stream 20 ms later
    /hole         answers after 50 ms, and loses all that the client sends for 300 ms
    /give/<bytes> answers with a body of that size

The log has `open <path>` for each request, then `complete <path> <bytes>` or
`reset <path>`, and `foreign <path>` if a request body has a byte in it that is no "b".
`joined` and `left` are for each connection.

The origin is on <port>. A relay that loses datagrams is in front of it on <port> + 2 (only
what /hole wants lost) and <port> + 3 (every eighth, in both directions). <port> + 1 is
http/1.1 over TCP, which answers "tcp".
Usage: hostile_origin.py <port> <cert> <key>"""
import asyncio
import os
import random
import ssl
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated, StreamReset

lossless_again = 0.0    # until then the relay loses everything from the client


def say(*what):
    print(*what, flush=True)


def after(seconds, work, *args):
    asyncio.get_running_loop().call_later(seconds, work, *args)


class Origin(QuicConnectionProtocol):
    h3 = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.paths = {}
        self.got = {}
        say("joined")

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.h3 = H3Connection(self._quic, enable_webtransport=True)
        elif isinstance(event, StreamReset) and \
                self.got.pop(event.stream_id, None) is not None:
            say("reset", self.paths[event.stream_id])
        elif isinstance(event, ConnectionTerminated):
            say("left")
        if self.h3 is None:
            return
        for e in self.h3.handle_event(event):
            sid = e.stream_id
            if isinstance(e, HeadersReceived) and b":path" in dict(e.headers):
                self.paths[sid] = dict(e.headers)[b":path"].decode()
                self.got[sid] = 0
                say("open", self.paths[sid])
                self.start(sid, *self.paths[sid].split("/")[1:])
            elif isinstance(e, DataReceived):
                if sid in self.got:
                    self.got[sid] += len(e.data)
                if e.data.count(b"b") != len(e.data):
                    say("foreign", self.paths[sid])
            if e.stream_ended and self.got.get(sid) is not None:
                say("complete", self.paths[sid], self.got.pop(sid))
                if self.paths[sid] == "/ok":
                    self.answer(sid)

    def answer(self, sid, status="200"):
        self.h3.send_headers(sid, [(b":status", status.encode())])
        self.h3.send_data(sid, b"ok", end_stream=True)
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

        elif what == "give":
            self.h3.send_headers(sid, [(b":status", b"200")])
            self.h3.send_data(sid, b"x" * int(arg), end_stream=True)
            self.transmit()

    def cut(self, sid):
        if sid not in self.got:    # over already
            return
        self._quic.reset_stream(sid, 0x100)
        self.transmit()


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
        if asyncio.get_running_loop().time() >= lossless_again and not self.loses():
            back.sendto(data)


async def answer_tcp(reader, writer):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        say("tcp", *head.decode().split(" ", 2)[:2])
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntcp")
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
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    await asyncio.start_server(answer_tcp, "127.0.0.1", port + 1, ssl=tls)
    say("pid", os.getpid())
    say("listening")
    await asyncio.Event().wait()


asyncio.run(main(*sys.argv[1:]))
