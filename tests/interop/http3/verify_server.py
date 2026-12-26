"""The HTTP/3 origins behind the certificate-verification matrix (verify.sh).

One process, one QUIC listener per case, each with its own certificate chain on its
own loopback address and port. Every listener would happily answer a request, so the
only thing standing between a client and the 200 is the client's own certificate check.

What each connection did is appended to the log file, one event per line:

    <case> <conn> open
    <case> <conn> handshake
    <case> <conn> stream id=<id> bytes=<n>
    <case> <conn> request method=<m> authority=<a> authorization=<value or ->
    <case> <conn> closed error_code=0x<n>

`handshake` is the client's last handshake flight, which would carry its certificate, and
`stream` covers its control and QPACK streams too, so a refused connection is one with an
`open`, a `closed` and nothing in between. aioquic reports the close
only once the connection has drained, after which it accepts no further packet, so a
reader that has seen `closed` has seen everything.

A <case> may end in "+<quirk>", which is not part of its name: "nocert" sends an empty
certificate list, and "slow" holds every datagram from the client back for a while.

Usage: verify_server.py <logfile> <case>=<address>=<port>=<chain.pem>=<key.pem> ...
Prints "listening" on stdout once every socket is bound.
"""

import asyncio
import itertools
import sys

from aioquic import tls
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    ProtocolNegotiated,
    QuicEvent,
    StreamDataReceived,
)
from cryptography.hazmat.primitives.serialization import Encoding

conn_ids = itertools.count(1)

SLOW_S = 0.4   # past the 250 ms after which navi starts on the host's next address


def hold_back(server):
    """Deliver what `server` receives SLOW_S late."""
    deliver = server.datagram_received
    loop = asyncio.get_running_loop()
    server.datagram_received = lambda data, addr: loop.call_later(
        SLOW_S, deliver, data, addr)


def send_no_certificates(chains):
    """Make a server configured with one of `chains` send an empty certificate list."""
    push = tls.push_certificate

    def push_certificate(buf, certificate):
        if any(certificate.certificates[0][0] == leaf for leaf in chains):
            certificate.certificates = []
        push(buf, certificate)

    tls.push_certificate = push_certificate


def make_protocol(case, log):
    class CaseProtocol(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.conn_id = next(conn_ids)
            self.h3 = None
            self.record("open")

        def record(self, what):
            log.write("%s %d %s\n" % (case, self.conn_id, what))
            log.flush()

        def quic_event_received(self, event: QuicEvent) -> None:
            if isinstance(event, ProtocolNegotiated):
                self.h3 = H3Connection(self._quic)
            elif isinstance(event, HandshakeCompleted):
                self.record("handshake")
            elif isinstance(event, StreamDataReceived):
                self.record("stream id=%d bytes=%d" % (event.stream_id, len(event.data)))
            elif isinstance(event, ConnectionTerminated):
                self.record("closed error_code=0x%x" % event.error_code)
            if self.h3 is None:
                return
            for h3_event in self.h3.handle_event(event):
                if isinstance(h3_event, HeadersReceived):
                    fields = dict(h3_event.headers)
                    self.record("request method=%s authority=%s authorization=%s" % (
                        fields[b":method"].decode(),
                        fields[b":authority"].decode(),
                        fields.get(b"authorization", b"-").decode()))
                if (isinstance(h3_event, (HeadersReceived, DataReceived))
                        and h3_event.stream_ended):
                    self.h3.send_headers(h3_event.stream_id, [(b":status", b"200")])
                    self.h3.send_data(h3_event.stream_id,
                                      b"case=" + case.encode(), end_stream=True)
                    self.transmit()

    return CaseProtocol


async def main(logfile, specs):
    with open(logfile, "a") as log:
        for spec in specs:
            case, address, port, chain, key = spec.split("=")
            case, _, quirk = case.partition("+")
            config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
            config.load_cert_chain(chain, key)
            if quirk == "nocert":
                send_no_certificates([config.certificate.public_bytes(Encoding.DER)])
            server = await serve(address, int(port), configuration=config,
                                 create_protocol=make_protocol(case, log))
            if quirk == "slow":
                hold_back(server)
        print("listening", flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2:]))
