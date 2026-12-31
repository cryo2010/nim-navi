"""The HTTP/3 origin for the streamed-response tests (tests/streamed_spec.nim).

The h3 twin of tests/support_streamed.nim: the same answers by path, with the compressed
bodies read from that file.

Usage: streamed_server.py <certfile> <keyfile> <port>
Prints "listening" on stdout once the socket is bound.
"""

import asyncio
import pathlib
import re
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

TWIN = pathlib.Path(__file__).parents[2] / "support_streamed.nim"


def fixture(name):
    literals = re.search(name + r" = hexToBytes\((.*?)\)", TWIN.read_text(), re.S)[1]
    return bytes.fromhex("".join(re.findall(r'"([0-9a-f]+)"', literals)))


STACKED = fixture("stacked")
FIVE = fixture("five")


def zstd_zeros(size):
    """`zstdZeros` of the twin: blocks of 128 KiB that repeat one byte."""
    count = size >> 17
    heads = (1 << 20 | 1 << 1 | (i == count) for i in range(1, count + 1))
    return bytes.fromhex("28b52ffd0038") + b"".join(
        head.to_bytes(3, "little") + b"\0" for head in heads
    )


def encoded(body, *codings):
    return 200, [("content-encoding", c) for c in codings], [body]


def events(text):
    return 200, [("content-type", "text/event-stream")], [text]


def sized(status):
    fields = [("content-encoding", "gzip, br"), ("content-length", str(len(STACKED)))]
    return status, fields, [STACKED]


FIXED = {
    "/bomb": encoded(fixture("brBomb"), "br"),
    "/large": encoded(zstd_zeros(64 << 20), "zstd"),
    "/huge": encoded(fixture("hugeBomb"), "zstd, gzip"),
    "/stacked": encoded(STACKED, "gzip, identity, br"),
    "/stacked-lines": encoded(STACKED, "gzip", "br"),
    "/stacked-cut": encoded(fixture("stackedCut"), "gzip, br"),
    "/five": encoded(FIVE, "gzip, gzip, gzip, gzip, gzip"),
    "/six": encoded(FIVE, "gzip, gzip, gzip, gzip, gzip, gzip"),
    "/unknown": encoded(b"as it is", "gzip, compress"),
    "/moved": (302, [("location", "/"), ("content-encoding", "br")], [fixture("brBomb")]),
    "/sized": sized(200),
    "/refused": sized(404),
    "/events-held": (
        200,
        [("content-type", "Text/Event-Stream ; charset=utf-8")],
        [b"data: one\n\n"],
    ),
    "/events-not": (200, [("content-type", "text/event-streamx")], [b"data: one\n\n"]),
    "/silent": None,
    "/held": (200, [], [b"one"]),
    "/slow": (200, [], [b"one", b"two"]),
    "/events": events(b"data: one\n\n"),
}

hits = 0
going = asyncio.Event()


def answer_to(path, last_id):
    """Status, fields and the pieces of the body; None to stay silent."""
    global hits
    if path == "/reset":
        hits = 0
        return 200, [], []
    if path == "/count":
        return 200, [], [str(hits).encode()]
    if path == "/go":
        going.set()
        return 200, [], []
    hits += 1
    if path == "/slow":
        going.clear()
    elif path == "/events-once":
        return (204, [], []) if hits == 2 else events(b"data: last\n\n")
    elif path == "/events-silent":
        return None if hits == 2 else events(b"data: one\n\n")
    elif path == "/events-padded":
        return events(b"id:  7 \t\ndata: [%s]\n\n" % last_id)
    elif path == "/events-blank":
        return events(b"id:  \t\ndata: [%s]\n\n" % last_id)
    return FIXED.get(path, (200, [], [b"ok"]))


class Origin(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.tasks = set()
        self.whole = {}  # the heads of `/whole` whose bodies have not ended, by stream

    def quic_event_received(self, event):
        for e in self.http.handle_event(event):
            head = dict(e.headers) if isinstance(e, HeadersReceived) else {}
            if head.get(b":path") == b"/whole" and not e.stream_ended:
                self.whole[e.stream_id] = head
                continue
            if isinstance(e, DataReceived) and e.stream_ended:
                head = self.whole.pop(e.stream_id, {})
            path = head.get(b":path")
            last_id = head.get(b"last-event-id", b"none")
            answer = answer_to(path.decode(), last_id) if path else None
            if answer:
                if head[b":method"] == b"HEAD":
                    answer = (*answer[:2], [])
                task = asyncio.ensure_future(self.respond(e.stream_id, path, *answer))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)

    async def respond(self, stream, path, status, fields, pieces):
        head = [(b":status", str(status).encode())]
        head += [(k.encode(), v.encode()) for k, v in fields]
        self.http.send_headers(stream, head, end_stream=not pieces)
        for i, piece in enumerate(pieces):
            if i > 0:
                await going.wait()
            last = i == len(pieces) - 1 and path not in (b"/held", b"/events-held")
            self.http.send_data(stream, piece, end_stream=last)
            self.transmit()
        self.transmit()


async def main():
    cert, key, port = sys.argv[1:4]
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(cert, key)
    await serve("127.0.0.1", int(port), configuration=config, create_protocol=Origin)
    print("listening", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
