"""An HTTP/3 origin for handles_test.nim that does what the path says and logs it.

    /<ms>/ok      answers "ok"                /<ms>/part   sends the start of a body
    /<ms>/upload  the same                    /<ms>/ws     accepts a WebSocket
    /<ms>/sse     sends one event
    /<ms>/reset   resets the stream           /<ms>/die    closes the connection
    /<ms>/bye     answers "ok", then closes the connection
    /<ms>/goaway  answers "ok", then sends a GOAWAY and refuses every later request

each after that many ms; /silent never answers. The log has `open <path>` for each
request, `gone <path>` once the client has given its stream up or the connection is over,
and `joined` and `left` for each connection. Requests other than GET and
CONNECT are logged as `<method> <path>` too. Usage: handles_origin.py <port> <cert> <key>"""
import asyncio
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.buffer import encode_uint_var
from aioquic.h3.connection import H3_ALPN, H3Connection, encode_frame
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    ProtocolNegotiated,
    StopSendingReceived,
    StreamReset,
)


def say(*what):
    print(*what, flush=True)


class Origin(QuicConnectionProtocol):
    h3 = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.running = {}             # the paths of the streams not over yet
        self.last = None              # the first stream id that a GOAWAY left out
        say("joined")

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.h3 = H3Connection(self._quic, enable_webtransport=True)
        elif isinstance(event, (StreamReset, StopSendingReceived)):
            self.gone(event.stream_id)
        elif isinstance(event, ConnectionTerminated):
            for sid in list(self.running):
                self.gone(sid)
            say("left")
        if self.h3 is None:
            return
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived) and b":path" in dict(e.headers):
                fields = dict(e.headers)
                path = fields[b":path"].decode()
                self.running[e.stream_id] = path
                say("open", path)
                if self.last is not None and e.stream_id >= self.last:
                    self._quic.reset_stream(e.stream_id, 0x10B)  # H3_REQUEST_REJECTED
                    self.transmit()
                    continue
                if fields[b":method"] not in (b"GET", b"CONNECT"):
                    say(fields[b":method"].decode(), path)
                if path != "/silent":
                    _, ms, what = path.split("/")
                    asyncio.get_running_loop().call_later(
                        int(ms) / 1000, self.answer, e.stream_id, what)

    def gone(self, sid):
        path = self.running.pop(sid, None)
        if path is not None:
            say("gone", path)

    def answer(self, sid, what):
        if sid not in self.running:
            return
        if what == "die":
            self.close()
            return
        if what == "reset":
            self._quic.reset_stream(sid, 0x102)
        else:
            kind = b"text/event-stream" if what == "sse" else b"text/plain"
            self.h3.send_headers(sid, [(b":status", b"200"), (b"content-type", kind)])
            if what in ("ok", "bye", "goaway"):
                self.h3.send_data(sid, b"ok", end_stream=True)
                del self.running[sid]
                asyncio.get_running_loop().call_later(0.02, self.leave, sid, what)
            elif what != "ws":
                self.h3.send_data(sid, b"data: one\n\n", end_stream=False)
        self.transmit()


    def leave(self, sid, what):
        if what == "bye":
            self.close()
        elif what == "goaway":
            self.last = sid + 4
            self._quic.send_stream_data(
                self.h3._local_control_stream_id,
                encode_frame(0x7, encode_uint_var(self.last)))
            self.transmit()


async def main(port, cert, key):
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(cert, key)
    await serve("127.0.0.1", int(port), configuration=config, create_protocol=Origin)
    say("listening")
    await asyncio.Event().wait()


asyncio.run(main(*sys.argv[1:]))
