"""The HTTP/3 origins behind the certificate-verification matrix (verify.sh).

One process, one QUIC listener per case, each with its own certificate chain on its
own loopback address and port. Every listener would happily answer a request, so the
only thing standing between a client and the 200 is the client's own certificate check.

What each connection did is appended to the log file, one event per line:

    <case> <conn> open
    <case> <conn> client-certificate <subject, or - for an empty list>
    <case> <conn> handshake
    <case> <conn> stream id=<id> bytes=<n>
    <case> <conn> request method=<m> authority=<a> authorization=<value or ->
    <case> <conn> closed error_code=0x<n>

`handshake` is the client's last handshake flight, which would carry its certificate, and
`stream` covers its control and QPACK streams too, so a refused connection is one with an
`open`, a `closed` and nothing in between. aioquic reports the close
only once the connection has drained, after which it accepts no further packet, so a
reader that has seen `closed` has seen everything.

A <case> may end in one or more "+<quirk>", which are not part of its name:
    nocert  send an empty certificate list
    mtls    ask the client for a certificate, and log what comes
    slow    hold every datagram from the client back for a while
    mute    complete the handshake, say nothing in HTTP/3, hang up 8 s later
    reset   reset the stream of every request
    hangup  close the connection on every request
    full    allow no request stream
"nocert" and "mtls" go by the certificate, so such a case needs one of its own.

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
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key

conn_ids = itertools.count(1)

SLOW_S = 0.4   # past the 250 ms after which navi starts on the host's next address


def load_credential(config, chain, key):
    """`config.load_cert_chain`, which refuses the key of another certificate: the case
    "badsig" has one."""
    with open(chain, "rb") as pem:
        config.certificate, *config.certificate_chain = x509.load_pem_x509_certificates(pem.read())
    with open(key, "rb") as pem:
        config.private_key = load_pem_private_key(pem.read(), password=None)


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


def request_certificates(leaves):
    """Make a server configured with one of `leaves` ask for a client certificate. The
    connection being served (`serving`) logs what it is sent."""
    hello = tls.Context._server_handle_hello
    received = tls.Context._server_handle_certificate

    def server_handle_hello(self, *args, **kwargs):
        if self.certificate.public_bytes(Encoding.DER) in leaves:
            self._request_client_certificate = True
        return hello(self, *args, **kwargs)

    def server_handle_certificate(self, *args, **kwargs):
        received(self, *args, **kwargs)
        cert = self._peer_certificate
        serving[0].record("client-certificate " + (
            cert.subject.rfc4514_string() if cert is not None else "-"))

    tls.Context._server_handle_hello = server_handle_hello
    tls.Context._server_handle_certificate = server_handle_certificate


serving = [None]   # the protocol whose datagram is being handled


def make_protocol(case, quirks, log):
    class CaseProtocol(QuicConnectionProtocol):
        def datagram_received(self, data, addr):
            serving[0] = self
            super().datagram_received(data, addr)

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.conn_id = next(conn_ids)
            self.h3 = None
            if "full" in quirks:
                self._quic._local_max_streams_bidi.value = 0
            self.record("open")

        def record(self, what):
            log.write("%s %d %s\n" % (case, self.conn_id, what))
            log.flush()

        def quic_event_received(self, event: QuicEvent) -> None:
            if isinstance(event, ProtocolNegotiated) and "mute" not in quirks:
                self.h3 = H3Connection(self._quic)
            elif isinstance(event, HandshakeCompleted):
                self.record("handshake")
                if "mute" in quirks:
                    asyncio.get_running_loop().call_later(8, self.close)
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
                    if "reset" in quirks:
                        self._quic.reset_stream(h3_event.stream_id, 0x10b)
                        self.transmit()
                        continue
                    if "hangup" in quirks:
                        self.close()
                        continue
                if (isinstance(h3_event, (HeadersReceived, DataReceived))
                        and h3_event.stream_ended):
                    self.h3.send_headers(h3_event.stream_id, [(b":status", b"200")])
                    self.h3.send_data(h3_event.stream_id,
                                      b"case=" + case.encode(), end_stream=True)
                    self.transmit()

    return CaseProtocol


async def main(logfile, specs):
    with open(logfile, "a") as log:
        nocert, mtls = [], []
        for spec in specs:
            case, address, port, chain, key = spec.split("=")
            case, *quirks = case.split("+")
            config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
            load_credential(config, chain, key)
            leaf = config.certificate.public_bytes(Encoding.DER)
            if "nocert" in quirks:
                nocert.append(leaf)
            if "mtls" in quirks:
                mtls.append(leaf)
            server = await serve(address, int(port), configuration=config,
                                 create_protocol=make_protocol(case, quirks, log))
            if "slow" in quirks:
                hold_back(server)
        send_no_certificates(nocert)
        request_certificates(mtls)
        print("listening", flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2:]))
