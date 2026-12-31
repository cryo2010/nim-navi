---
description: "What navi raises, and how to handle status codes yourself."
---

# Errors

By default a non-2xx response raises `HttpError`, which carries the full response:

```nim
try:
  discard api.get("https://example.com/missing")
except HttpError as e:
  echo e.response.status   # 404
  echo e.response.body
```

## Handling status codes yourself

Turn `throwHttpErrors` off to get every response back:

```nim
api.config.throwHttpErrors = false

let res = api.get("https://example.com/missing")
if not res.ok:
  echo "failed with ", res.status
```

[`stream()`](/guide/downloads) and [`parallel()`](/guide/http2-and-http3#parallel-on-the-sync-client) never
raise for a status, whatever this setting says. Check `ok` or `status` on what they return.

## Exceptions

| Exception | Raised when |
| --- | --- |
| `HttpError` | The response is not 2xx. `e.response` has all of it. |
| `TimeoutError` | A [timeout](/guide/timeouts) expired. |
| `RequestCancelledError` | The request's [`CancelToken`](/guide/cancellation) was cancelled. |
| `ResponseTooLargeError` | The body is over [`maxResponseBytes`](/guide/responses#size-limits). |
| `HeaderTooLargeError` | A header or trailer section of the response is over 128 KiB, or over 256 KiB decoded on HTTP/2, or on HTTP/3 a field name is over 256 bytes or a value over 64 KiB. |
| `ProtocolError` | The server does not speak a protocol that [`config.http`](/guide/http2-and-http3#choosing-protocols) allows. |
| `UnprocessedError` | The server did not process the request, and trying again did not help. It is safe to send again. |
| `KeepAliveRaceError` | The connection closed after the request was sent and before a response began. The server may have acted on it. An `IOError`. |
| `ClientClosedError` | The request needs a new connection, or on `navi/js` has yet to be sent, and the client is closed. An `IOError`. |
| `WsHandshakeError` | The server refused a [WebSocket](/guide/websockets) handshake, or selected what was not offered. An `IOError`, with `status` and `headers`. |
| `WsBusyError` | Nothing was sent, since a `ws.stream(writer)` block has a message under way. An `IOError`, but the WebSocket is fine. |
| `WsMessageTooLarge` | A WebSocket message is over `maxMessageBytes`. |
| `UrlError` | The URL, or that of a redirect, is not one navi [sends requests to](/guide/requests). A `ValueError`; it is not retried. |
| `ValueError` | The request or the configuration is invalid: a line break in a header or in the content type of a multipart part, a bad proxy URL. Also a compressed response that is malformed, that names more than five content codings, or that goes on for 16 MiB without decoding to anything. |
| `JsonParsingError` | `res.data` on a body that is not JSON. |

Other network failures surface as the error of the socket layer, such as `OSError` or `IOError`. One of them is
an HTTP/1.1 answer without a `Content-Length` or chunked framing from a server that closes before it has read all
of the request: that resets the connection, so nothing says that the answer is complete.

A server that hangs up while navi sends is always such an error, never the signal `SIGPIPE`. So a program that
does not ignore the signal, as with `-d:noSignalHandler`, is safe too. (On Linux that takes OpenSSL 1.1 or later.
chronos ignores the signal for the whole program itself, and relies on that: leave it so with that client.)

An exception that your own sink, body producer or `trailersAtEnd` raises reaches you from the call, and the
request ends there. That goes for a `Defect` too, except on chronos, where a `Defect` always ends the program.

## TLS failures

A failed handshake raises `ValueError` on the sync and asyncdispatch clients and `IOError` on chronos. If
the server's certificate was refused, the message has the reason and its X509 code:

```txt
certificate verification failed: certificate has expired (10)
```

When a host has several addresses and all of them fail, that rejection is the error you get, even if the
last address merely refused the connection. A connect timeout still reports as a timeout, except over
HTTP/3, where silence is how a dead address looks.

::: details HTTP/3
A handshake that TLS refuses raises `QuicTlsError`, a `QuicError`, and navi falls back to HTTP/2 or
HTTP/1.1 as usual. The message names the cause, and nothing is written to stderr. The entry modules do not
re-export the type, so import `navi/backend/quic` to catch it by name.
:::

## Broken connections and responses

These are the same on every protocol, for requests, `stream()`, `sse()` and WebSockets:

- The connection ends before a response has begun: `KeepAliveRaceError`.
- The connection ends later, the server resets the stream, or what it sent is no HTTP response:
  `IOError`. On HTTP/2 and HTTP/3 a stream like that fails by itself, and the other requests on
  the connection go on.

::: details HTTP/3
All errors of the QUIC transport are `IOError`s: `QuicError` if the request could not be sent, and its
subtype `QuicSubmittedError` if the server reset the stream before it began to answer. You only see them
when navi may not [send the request again](/guide/retries) over HTTP/2 or HTTP/1.1.

The limits for a single field are those of nghttp3, which estimates the size of a compressed string: a
value that is sent with Huffman coding can reach its limit from about 47 KB on, and a name from about 190 bytes.
:::
