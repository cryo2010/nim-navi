---
description: "Protocol negotiation, HTTP/2 multiplexing and the opt-in HTTP/3 build."
---

# HTTP/2 and HTTP/3

You do not have to do anything to use HTTP/2. Over https, navi offers it with ALPN, and falls back to HTTP/1.1 if the
server does not agree. Your code stays the same. To see which protocol was used:

```nim
let res = api.get("https://nghttp2.org/")
echo res.httpVersion   # "HTTP/2"
```

## Multiplexing

Concurrent async requests to the same origin share one connection. Start them, and await them together:

```nim
import navi/asyncdispatch

proc main() {.async.} =
  let api = newNavi()
  let results = await all(@[
    api.get("https://nghttp2.org/httpbin/get"),
    api.get("https://nghttp2.org/httpbin/ip"),
    api.get("https://nghttp2.org/httpbin/user-agent"),
  ])                       # three streams, one connection
  for r in results: echo r.status

waitFor main()
```

### `parallel()` on the sync client

The sync client cannot have several requests in flight, but it can send a batch of GET requests over one connection:

```nim
import navi

let api = newNavi()
let results = api.parallel(@[
  "https://nghttp2.org/httpbin/get",
  "https://nghttp2.org/httpbin/ip",
])
for r in results: echo r.status
```

Each one still gets redirects, retries, decompression and cookies.

::: warning
`parallel` does not raise for a non-2xx status, so check `ok` on each result. A request that got no response at all is
[retried](/guide/retries) like a single one. If it still has none, `parallel` raises its error, and the other responses
are lost with it.
:::

## HTTP/3

HTTP/3 needs a [`-d:naviHttp3` build](/guide/installation#http-3). It is then on for every client that leaves
`config.http` alone. navi starts with HTTP/2 or HTTP/1.1 and switches an origin to HTTP/3 once it advertises
`Alt-Svc: h3`.

- If QUIC does not get through, navi falls back to HTTP/2 or HTTP/1.1, and leaves HTTP/3 alone for that origin for a
  while. It does the same if the server takes the connection but does not answer.
- All [TLS settings](/guide/tls) apply to HTTP/3 too: trust store, client certificate, pins, verify callback and
  ciphers.
- HTTP/3 is not used with a [proxy](/guide/proxies), a [Unix socket](/guide/unix-sockets), or a `tls.maxVersion` below
  TLS 1.3.

## Choosing protocols

`config.http` is the set of protocols a client may use. The default is `{H1, H2}`, and `{H1, H2, H3}` in a
`-d:naviHttp3` build. Set it before you create the client:

```nim
var config = initNaviConfig()
config.http = {H1, H2}   # no HTTP/3 for this client
let api = newNavi(config)
```

The set is strict. If the server speaks none of the protocols in it, `request`, `stream`, `sse` and `parallel` raise
`ProtocolError` instead of using another one, before they send the request, and without a retry. An `http://` URL takes
HTTP/1.1, so it needs `H1` in the set. For `{H3}` alone, navi still makes the first request to an `https://` origin over
HTTP/2 or HTTP/1.1 to discover HTTP/3.

On `navi/js` the runtime picks the protocol, and `config.http` has no effect.
