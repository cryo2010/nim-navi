# HTTP/3 server (aioquic) that accepts a WebSocket Extended CONNECT (RFC 9220) and
# echoes WebSocket frames back. Client frames are masked; server frames are unmasked
# (RFC 6455). aioquic handles QUIC/h3; we do RFC 6455 framing over the CONNECT
# stream's DATA.
#
# WS_ENABLE_CONNECT=0 flips the server into the "no Extended CONNECT" mode used by
# the RFC 9220 gate test: its SETTINGS carries ENABLE_CONNECT_PROTOCOL=0, so a
# conforming client must refuse to send the CONNECT at all. It still answers one
# with 200 if it arrives, so a client that ignores the setting is caught by the test
# rather than masked by a server-side rejection.
#
# /pick and /extend select a subprotocol and an extension that the client did not offer.
#
# The paths under /send/ are for backpressure.nim, and three of them for ends.inc. They answer each message with its
# length ("got <n>") instead of echoing it, and stop granting flow-control window when the
# tunnel opens, so the client can send WS_WINDOW bytes and no more. What else happens:
#
#   /send/deaf    nothing
#   /send/late    after a second all the window the client wants
#   /send/slow    some more room every 150 ms
#   /send/reset, /send/stop, /send/half, /send/bye
#                 after 300 ms a RESET_STREAM, a STOP_SENDING, a FIN, or the end of the
#                 connection
#   /send/talk    the server goes on talking: a message and a ping every 20 ms
#   /send/count   600 messages, "0" to "599", 2 ms apart, and then nothing
#   /send/frozen  after 200 ms the server does nothing at all for 2 s
#   /send/pings   200,000 pings of 100 bytes as fast as they go out, and never any room
import asyncio, os, struct, time
from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from aioquic.h3.connection import H3Connection, Setting
from aioquic.h3.events import HeadersReceived, DataReceived

ENABLE_CONNECT = os.environ.get("WS_ENABLE_CONNECT", "1") != "0"

# aioquic advertises SETTINGS_ENABLE_CONNECT_PROTOCOL=1 unconditionally, so a server
# without Extended CONNECT support has to override the local settings. Fail loudly if
# a future aioquic renames the hook, rather than silently testing nothing.
if not hasattr(H3Connection, "_get_local_settings"):
    raise RuntimeError("aioquic: no _get_local_settings hook to disable "
                       "SETTINGS_ENABLE_CONNECT_PROTOCOL")


class NoConnectProtocolH3(H3Connection):
    """An h3 connection whose SETTINGS says Extended CONNECT is NOT available.

    RFC 8441 3 (which RFC 9220 carries into h3) treats any value other than 1 as
    unsupported, so 0 is equivalent to omitting the setting.
    """

    def _get_local_settings(self):
        settings = dict(super()._get_local_settings())
        settings[Setting.ENABLE_CONNECT_PROTOCOL] = 0
        return settings


def parse_frames(buf):
    frames, off = [], 0
    while True:
        if len(buf) - off < 2:
            break
        b0, b1 = buf[off], buf[off + 1]
        opcode, masked, ln, p = b0 & 0x0F, (b1 & 0x80) != 0, b1 & 0x7F, off + 2
        if ln == 126:
            if len(buf) - off < 4:
                break
            ln, p = struct.unpack_from("!H", buf, off + 2)[0], off + 4
        elif ln == 127:
            if len(buf) - off < 10:
                break
            ln, p = struct.unpack_from("!Q", buf, off + 2)[0], off + 10
        mask = None
        if masked:
            if len(buf) < p + 4:
                break
            mask, p = buf[p:p + 4], p + 4
        if len(buf) < p + ln:
            break
        payload = bytes(buf[p:p + ln])
        if masked:           # in one go: byte by byte, 4 MB take longer than a client waits
            key = (bytes(mask) * (ln // 4 + 1))[:ln]
            payload = (int.from_bytes(payload, "big") ^ int.from_bytes(key, "big")).to_bytes(ln, "big")
        frames.append((opcode, payload))
        off = p + ln
    return frames, buf[off:]


def encode_frame(opcode, payload):
    n = len(payload)
    if n < 126:
        h = bytes([0x80 | opcode, n])
    elif n <= 0xFFFF:
        h = bytes([0x80 | opcode, 126]) + struct.pack("!H", n)
    else:
        h = bytes([0x80 | opcode, 127]) + struct.pack("!Q", n)
    return h + payload


class WsH3Protocol(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._http = None
        self._bufs = {}

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            # An Extended CONNECT (WebSocket) client requires
            # SETTINGS_ENABLE_CONNECT_PROTOCOL=1, which aioquic always advertises;
            # NoConnectProtocolH3 is the opposite, for the gate test.
            cls = H3Connection if ENABLE_CONNECT else NoConnectProtocolH3
            self._http = cls(self._quic)
        if self._http is not None:
            for e in self._http.handle_event(event):
                self._h3_event(e)

    def _starve(self, sid, what):
        quic, loop = self._quic, asyncio.get_running_loop()
        limits = ("_write_stream_limits", "_write_connection_limits")
        grant = {name: getattr(quic, name) for name in limits}   # fails if aioquic renames

        def starve():
            for name in limits:
                setattr(quic, name, lambda *a, **k: None)

        def feed():
            for name in limits:
                setattr(quic, name, grant[name])
            if sid in quic._streams:         # or its window is not looked at
                quic._queue_stream(quic._streams[sid])
            self.transmit()

        def trickle():
            feed()
            starve()

        starve()

        def every(seconds, act):
            def turn():
                if quic._state.name != "CONNECTED" or sid not in quic._streams:
                    return
                act()
                loop.call_later(seconds, turn)
            loop.call_later(seconds, turn)

        def talk():
            self._http.send_data(sid, encode_frame(1, b"news") + encode_frame(9, b"?"), False)
            self.transmit()

        def end(act):
            def run():
                act()
                self.transmit()
            loop.call_later(0.3, run)

        if what == "late":
            loop.call_later(1, feed)
        elif what == "slow":
            every(0.15, trickle)
        elif what == "reset":
            end(lambda: quic.reset_stream(sid, 0x102))
        elif what == "stop":
            end(lambda: quic.stop_stream(sid, 0x102))
        elif what == "half":
            end(lambda: self._http.send_data(sid, b"", True))
        elif what == "bye":
            end(self.close)
        elif what == "talk":
            every(0.02, talk)
        elif what == "frozen":
            loop.call_later(0.2, time.sleep, 2)
        elif what == "count":
            count = iter(range(600))
            began = loop.time()

            def tell():
                # Those that are due, as the timer is late on a busy machine.
                while (n := next(count, None)) is not None:
                    self._http.send_data(sid, encode_frame(1, b"%d" % n), False)
                    self.transmit()
                    if began + 0.002 * (n + 1) > loop.time():
                        break
            every(0.002, tell)
        elif what == "pings":
            self._http.send_data(sid, encode_frame(9, b"?" * 100) * 200_000, False)

    def _h3_event(self, e):
        if isinstance(e, HeadersReceived):
            hd = dict(e.headers)
            if hd.get(b":path") == b"/refuse":
                self._http.send_headers(
                    e.stream_id, [(b":status", b"403"), (b"x-reason", b"no entry")],
                    end_stream=True)
            elif hd.get(b":method") == b"CONNECT" and hd.get(b":protocol") == b"websocket":
                answer = [(b":status", b"200"), (b"x-origin", b"interop"),
                          (b"set-cookie", b"met=1; Secure"),
                          (b"x-got", hd.get(b"authorization", b"") + b"|" + hd.get(b"cookie", b""))]
                if hd[b":path"] == b"/pick":                # which the client did not offer
                    answer.append((b"sec-websocket-protocol", b"chat"))
                elif hd[b":path"] == b"/extend":
                    answer.append((b"sec-websocket-extensions", b"permessage-deflate"))
                if b"sec-websocket-protocol" in hd:
                    offered = hd[b"sec-websocket-protocol"].split(b",")
                    answer.append((b"sec-websocket-protocol", offered[-1].strip()))
                self._http.send_headers(e.stream_id, answer)
                self._bufs[e.stream_id] = b""
                self._path = hd[b":path"].decode()
                if self._path.startswith("/send/"):
                    self._starve(e.stream_id, self._path[len("/send/"):])
            else:
                self._http.send_headers(e.stream_id, [(b":status", b"404")], end_stream=True)
            self.transmit()
        elif isinstance(e, DataReceived) and e.stream_id in self._bufs:
            self._bufs[e.stream_id] += e.data
            frames, self._bufs[e.stream_id] = parse_frames(self._bufs[e.stream_id])
            for opcode, payload in frames:
                if opcode == 8:
                    print("WS_H3_CLOSE", int.from_bytes(payload[:2], "big"), flush=True)
                if self._path.startswith("/send/"):
                    if opcode not in (1, 2):
                        continue
                    opcode, payload = 1, b"got %d" % len(payload)
                self._http.send_data(e.stream_id, encode_frame(opcode, payload), end_stream=False)
            self.transmit()


async def main():
    host = os.environ.get("WS_HOST", "127.0.0.1")
    port = int(os.environ.get("WS_PORT", "4433"))
    cfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    cfg.idle_timeout = float(os.environ.get("WS_IDLE_TIMEOUT", "60"))
    if "WS_WINDOW" in os.environ:
        cfg.max_stream_data = int(os.environ["WS_WINDOW"])
    cfg.load_cert_chain(os.environ["WS_CERT"], os.environ["WS_KEY"])
    await serve(host, port, configuration=cfg, create_protocol=WsH3Protocol)
    print("WS_H3_SERVER_READY connect_protocol=%d" % int(ENABLE_CONNECT), flush=True)
    await asyncio.Future()


asyncio.run(main())
