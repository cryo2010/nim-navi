---
description: "Read responses: status, headers, JSON, text, decompression and size limits."
---

# Responses

```nim
let res = api.get("https://example.com")

echo res.status        # int, such as 200
echo res.ok            # true for a 2xx status
echo res.httpVersion   # "HTTP/1.1", "HTTP/2" or "HTTP/3"
echo res.headers.get("content-type")
echo res.body          # the raw body, as a string
```

| Accessor | Gives you |
| --- | --- |
| `res.status`, `res.reason` | The status code, and its reason phrase |
| `res.ok` | Whether the status is 2xx |
| `res.headers` | The response [`Headers`](/guide/requests#headers) |
| `res.body` | The body as a `string`. View it as bytes with `res.body.toOpenArrayByte(0, res.body.high)` |
| `res.text` | The body decoded to UTF-8 |
| `res.data` | The body parsed as a `JsonNode` |
| `res.trailers` | Trailing header fields, if there were any |
| `res.httpVersion` | The protocol used. Empty on `navi/js` |
| `res.bodyTruncated` | Whether a [download sink](/guide/downloads#push-with-a-sink) stopped early |

A non-2xx response [raises `HttpError`](/guide/errors) unless you opt out.

## JSON

`res.data` parses the body once and caches the result on the native clients. It ignores `Content-Type`
and raises `JsonParsingError` if the body is not JSON.

```nim
let user = api.get("users/42").data
echo user["name"].getStr

type User = object
  id: int
  name: string

echo api.get("users/42").data.to(User)
```

## Text and charsets

`res.body` holds the bytes as they came. `res.text` decodes them to UTF-8, from a byte order mark or the
charset in `Content-Type`. It knows UTF-8, US-ASCII, Latin-1, Windows-1252 and UTF-16 LE/BE, and puts
U+FFFD in place of what cannot be decoded, so the result is valid UTF-8. For any other charset it returns
the raw bytes.

## Decompression

navi sends `Accept-Encoding: gzip, deflate, br, zstd` and decodes the body transparently. gzip and deflate
use the system zlib. `br` and `zstd` use `libbrotlidec` and `libzstd`, which load only when a server sends
those encodings.

Several codings on one response, as in `Content-Encoding: gzip, br`, are all undone, in the same way for
`stream()`, sinks and buffered calls. A response with a coding that navi does not know is left as it came,
`Content-Encoding` header included. More than five are an error (`ValueError`).

The headers are those of the body you get. Once it is decoded, `Content-Encoding` is gone, and `Content-Length` is
the decoded size, or gone as well for `stream()` and sinks, where the size is not known yet. So you can
[pass both on](/guide/full-duplex), but not `Transfer-Encoding`. The answer to a `HEAD` request keeps them.

To get the encoded bytes instead:

```nim
api.config.decompress = false
```

On `navi/js` the runtime decodes bodies, and `decompress` has no effect.

## Size limits

`maxResponseBytes` caps the body. A larger response raises `ResponseTooLargeError`.

```nim
api.config.maxResponseBytes = 10 * 1024 * 1024   # 10 MiB; 0, the default, is unlimited
```

On the native clients the cap counts decompressed bytes, so it also stops decompression bombs. It is
checked as the body arrives: the request ends as soon as the cap is passed, or at once if `Content-Length`
says that it will be. A compressed body is decoded in steps of 64 KiB, so that a few bytes which expand to
gigabytes never do so at once.

A body that is not streamed is held in a single buffer. Each time it outgrows that, it is moved to a larger
one, which can stop the event loop for tens of milliseconds at 200 MB. For a body of that size, use
[a sink or `stream()`](/guide/downloads).

::: warning Set a cap for servers you do not trust
Without one, a server can send as much as it likes. The cap does not cover WebSockets, which have
[`maxMessageBytes`](/guide/websockets#limits), or [event streams](/guide/server-sent-events), which are
unbounded by design.
:::
