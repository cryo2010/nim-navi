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
import asyncio, os, struct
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
        payload = bytearray(buf[p:p + ln])
        if masked:
            for i in range(ln):
                payload[i] ^= mask[i & 3]
        frames.append((opcode, bytes(payload)))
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
            self._http = cls(self._quic, enable_webtransport=ENABLE_CONNECT)
        if self._http is not None:
            for e in self._http.handle_event(event):
                self._h3_event(e)

    def _h3_event(self, e):
        if isinstance(e, HeadersReceived):
            hd = dict(e.headers)
            if hd.get(b":path") == b"/refuse":
                self._http.send_headers(
                    e.stream_id, [(b":status", b"403"), (b"x-reason", b"no entry")],
                    end_stream=True)
            elif hd.get(b":method") == b"CONNECT" and hd.get(b":protocol") == b"websocket":
                answer = [(b":status", b"200"), (b"x-origin", b"interop")]
                if b"sec-websocket-protocol" in hd:
                    offered = hd[b"sec-websocket-protocol"].split(b",")
                    answer.append((b"sec-websocket-protocol", offered[-1].strip()))
                self._http.send_headers(e.stream_id, answer)
                self._bufs[e.stream_id] = b""
            else:
                self._http.send_headers(e.stream_id, [(b":status", b"404")], end_stream=True)
            self.transmit()
        elif isinstance(e, DataReceived) and e.stream_id in self._bufs:
            self._bufs[e.stream_id] += e.data
            frames, self._bufs[e.stream_id] = parse_frames(self._bufs[e.stream_id])
            for opcode, payload in frames:
                if opcode == 8:
                    print("WS_H3_CLOSE", int.from_bytes(payload[:2], "big"), flush=True)
                self._http.send_data(e.stream_id, encode_frame(opcode, payload), end_stream=False)
            self.transmit()


async def main():
    host = os.environ.get("WS_HOST", "127.0.0.1")
    port = int(os.environ.get("WS_PORT", "4433"))
    cfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    # enable_webtransport (which makes H3Connection advertise
    # SETTINGS_ENABLE_CONNECT_PROTOCOL=1) requires a datagram frame size.
    cfg.max_datagram_frame_size = 65536
    cfg.idle_timeout = float(os.environ.get("WS_IDLE_TIMEOUT", "60"))
    cfg.load_cert_chain(os.environ["WS_CERT"], os.environ["WS_KEY"])
    await serve(host, port, configuration=cfg, create_protocol=WsH3Protocol)
    print("WS_H3_SERVER_READY connect_protocol=%d" % int(ENABLE_CONNECT), flush=True)
    await asyncio.Future()


asyncio.run(main())
