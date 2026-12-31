---
description: "Open WebSockets, send and receive messages, stream large ones and detect dead peers."
---

# WebSockets

Open a WebSocket with `websocket()`, then `send`, `receive` and `close`:

::: code-group

```nim [sync]
let ws = api.websocket("wss://example.com/socket")

ws.send("hello")
let msg = ws.receive()   # blocks until a whole message has arrived
case msg.kind
of wmText, wmBinary: echo msg.data
of wmClose: echo "closed: ", msg.closeCode

ws.close()
```

```nim [async]
let ws = await api.websocket("wss://example.com/socket")

await ws.send("hello")
let msg = await ws.receive()
case msg.kind
of wmText, wmBinary: echo msg.data
of wmClose: echo "closed: ", msg.closeCode

await ws.close()
```

:::

It works on all four clients and takes `ws://` and `wss://` URLs. `http` and `https` are mapped to them.

- `send` sends text, which must be UTF-8, or it raises a `ValueError`. Pass `binary = true` to send bytes.
- A `send` that returns has given all of the message to the connection, which does not mean that the peer got it. An
  `IOError` from `send` means that the connection or its stream has ended. Whether the `send` that crosses with that
  end raises depends on timing, so leave the end to `receive`: it still returns what had arrived, and then the close.
- `receive` always returns a whole message. navi reassembles fragments and answers pings for you.
- [Middleware](/guide/middleware) does not apply to `websocket()`.

## Closing

`close()` sends a close frame with code 1000, or the `code` and `reason` you pass. It waits about a second at most
for a peer that does not take it. `abort()` drops the connection without a close frame, which the server sees as
1006 (native clients only).

When the peer closes, `receive` returns a message of kind `wmClose`. Its `data` is the reason, and its `closeCode`
says what happened:

| `closeCode` | Meaning |
| --- | --- |
| The peer's code | The close frame had one, such as `closeNormal` (1000) or `closeGoingAway` (1001) |
| `closeNoStatus` (1005) | The close frame had no code, which is legal and not the same as 1000 |
| `closeAbnormal` (1006) | The connection ended without a close frame |

Closing the client does not close a WebSocket that is open: it carries on until you close it, on all clients and
protocols.

A close is reported once. A `receive` after it, or after your own `close`, raises an `IOError`. So does one that is
waiting while you close, and messages that had arrived but not been received are dropped. Once a WebSocket has
failed, every later `receive` raises that error again.

::: details Codes and reasons that `close` takes
`code` can be 1000 to 1003, 1007 to 1014, or 3000 to 4999 for your own use, and `reason` is UTF-8 of up to 123 bytes.
`close` raises a `ValueError` for anything else while a frame would still go out. 1005, 1006 and 1015 never appear on
the wire (RFC 6455, 7.4.1). After the peer has closed, passing its code back with `ws.close(msg.closeCode)`
is a safe no-op.

On `navi/js` the runtime sends no code but 1000 and 3000 to 4999. With any other, the frame has none.
:::

## Subprotocols and handshakes

The handshake carries what a request to the same URL would: `config.headers`, [`config.auth`](/guide/authentication)
and the [cookies](/guide/cookies) of the client. The `headers` that you pass win over all of them, and cookies that
the server sets in its answer are kept. Digest authentication is the exception, since navi does not answer a challenge
to a handshake. Fields of the handshake itself, such as `Host` and `Upgrade`, are navi's own and dropped if you set
them, and `user:password@` in the URL is ignored, as in a request.

Offer subprotocols in the headers, and read the server's choice from `ws.protocol`, which is `""` for none.
`ws.headers` has the whole handshake response.

```nim
try:
  let ws = api.websocket("wss://example.com/socket",
    headers = initHeaders({"sec-websocket-protocol": "chat.v2, chat.v1"}))
  echo ws.protocol
except WsHandshakeError as e:
  echo "refused with ", e.status
```

A server that refuses the handshake, or selects a subprotocol or an extension that you did not offer, raises
`WsHandshakeError`, an `IOError` with its `status` and `headers`. This
section applies to the native clients: on `navi/js` the runtime does the handshake. It decides which cookies go along,
and your `headers`, `config.headers` and `config.auth` are ignored. A handshake that fails is a plain `IOError` there.
[More on that](/guide/choosing-a-client#what-the-runtime-decides).

## Limits

Pass `maxMessageBytes` to bound a message. A larger one closes the connection with code 1009 and raises
`WsMessageTooLarge`, as soon as the header of a frame tells that it will not fit.

```nim
let ws = api.websocket("wss://example.com/socket", maxMessageBytes = 8 * 1024 * 1024)
```

::: warning Set it for servers you do not trust
It is `0` by default. That limits a single frame to 64 MiB, but a peer can grow one message forever with continuation
frames. `maxResponseBytes` does not apply to a WebSocket.
:::

## Detecting a dead peer

With `keepAlive`, navi sends a ping when a `receive` has waited that many milliseconds without any data. If another
interval passes with nothing back, it closes the connection and raises `TimeoutError`.

```nim
let ws = api.websocket("wss://example.com/socket", keepAlive = 30_000)
```

It is off by default, and does nothing on `navi/js`, whose runtime manages its own keepalive.

::: details Large sends to slow peers
A peer that is still taking a large send is not dead: its answer to the ping is waiting behind that data, and each
time it takes some it gets both intervals again. navi sees that in steps only (on macOS some 400 KB each), so choose
an interval longer than half of what the slowest peer you accept needs for one step.
:::

To stop waiting for a message without closing the socket, set [`timeouts.read`](/guide/timeouts#read-timeouts-in-detail).

## Streaming large messages

A message can be streamed in chunks instead of being held in memory. `ws.stream()` reads the next inbound
message, and `ws.stream(writer)` sends one:

::: code-group

```nim [sync]
let reader = ws.stream()
reader.each(chunk):
  output.write(chunk)

ws.stream(writer):
  for chunk in chunks:
    writer.write(chunk)
```

```nim [async]
let reader = await ws.stream()
reader.each(chunk):       # `each` awaits for you
  output.write(chunk)

ws.stream(writer):
  for chunk in chunks:
    await writer.write(chunk)
```

:::

**Reading.** `reader.kind` tells text from binary. If a close came instead of a message, it is `wmClose` and
`reader.closeCode` has the code. You get one chunk per frame, or chunks of at most 64 KiB if the frame is larger. No size
limit applies here, not even `maxMessageBytes`, so bound what you store. A message that a close or a lost connection
cuts off raises `IOError`, and `reader.closeCode` tells why. As with
[downloads](/guide/downloads#pull-with-a-handle), `break` cannot leave `each`. Raise to stop early, which closes the
connection.

To skip the rest of a message, stop calling `readChunk` and ask for the next one: `receive` and `stream` read past what
is left, however large, without keeping it. That takes as long as the server goes on sending the message, and
`maxMessageBytes` does not end it. The reader that you left raises `IOError` from then on. That also holds
after a `readChunk` that was cancelled or timed out, or you can go on reading with it. In the same way `stream` gives
you all of a message of which a `receive` that timed out had read a part.

**Writing.** Leaving the block sends the final frame. Use `ws.streamBinary(writer)` for a binary message. An
exception inside the block closes the connection, since half a message cannot be completed. While the block is open
no other message can start: `send` and a second `stream(writer)` raise `WsBusyError`, in the block and in any other
task. That is an `IOError` which says that the WebSocket is fine: try again after the block.

`return` and `break` finish the message as well. They never raise: if the message cannot be finished, the connection is
closed, and the next `send` or `receive` raises.

On `navi/js` the runtime owns the framing: a streamed read gives you the message as one chunk, and a streamed write
is buffered until the block ends, where `return` and `break` raise if it cannot be sent. After an exception the
connection is closed with a frame that has no code.

## Over HTTP/2 and HTTP/3

navi opens WebSockets with an HTTP/1.1 upgrade whenever `config.http` allows HTTP/1.1, which it does by default. To
tunnel one through HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220) instead, leave `H1` out:

```nim
var config = initNaviConfig()
config.http = {H2}   # or {H3} in a -d:naviHttp3 build
let api = newNavi(config)

let ws = api.websocket("wss://example.com/socket")
```

All three native clients support both, and the API is the same. If no allowed protocol works, because the URL has no
TLS or the server does not accept Extended CONNECT, `websocket()` raises `ProtocolError` rather than silently
downgrading.

::: info Sync WebSockets over HTTP/3
A background thread keeps the QUIC connection alive between your calls, so this needs a `--threads:on` build, which
is Nim's default.
:::
