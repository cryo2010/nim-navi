---
description: "Keep-alive, pool sizes, HTTP/2 windows and keepalive, Happy Eyeballs, and closing a client."
---

# Connection pool

Every client reuses its connections. When a response is complete and the server allows it, the connection goes back to
a pool, and the next request to the same origin skips the TCP and TLS handshakes. So create one client and keep it,
rather than one per request.

On `navi/js` the runtime manages connections, and nothing on this page applies but
[closing a client](#closing-a-client). A request that the server already has goes on to its end. Whatever still has to
be sent raises `ClientClosedError`: a retry, the next hop of a redirect, a request that a middleware holds back. A
`stream()` ends with that error at once, and an event stream without one.

## Pool size

```nim
var config = initNaviConfig()
config.maxIdleConnsPerHost = 4    # idle connections per origin; 0 means 8
config.maxIdleConns = 100         # idle connections overall; 0 means no limit
config.idleConnTimeout = 90_000   # close a connection after 90 s idle; 0 means never
let api = newNavi(config)
```

The async clients close an idle connection within a second after its time is up, shared HTTP/2 and HTTP/3
connections included. The sync client has nothing that runs between requests: it never uses such a connection again,
but closes it only when the next request is made, to whichever origin, or the client is closed.

The pool gets its sizes when the client is created, so changing them on a live client has no effect.

## Closing a client

Call `close()` when you are done with a client. It closes the idle connections and frees their TLS state. It is final: a
request that needs a new connection after that raises `ClientClosedError`.

::: code-group

```nim [sync]
api.close()
```

```nim [async]
await api.close()
```

:::

What is under way at that moment ends in different ways:

- An open WebSocket carries on until you close it. An event stream ends.
- On the async clients a request or a `stream()` over HTTP/1.1 carries on to its end. One over HTTP/2 or HTTP/3, whose
  connection is shared, fails with `ClientClosedError`.
- On the sync client an open `stream()` carries on, over any protocol.
- On `navi/js` a request that the server already has carries on, and a `stream()` fails with `ClientClosedError`.

A client that is dropped without `close()` gives back its connections and TLS state too, but only when the garbage
collector gets to it. An async client leaves the connections to its event loop, so they stay open if that never runs
again, as in a thread that ends: `close()` the client there.

With `--mm:refc` a destructor cannot hand anything to the event loop. An async client that is dropped gives back only its
TLS state there, and a dropped stream or WebSocket of one nothing, so `close()` them all.

## Stale connections

A server may close an idle connection at any time. navi checks a connection before it uses it, and drops one that the
server has closed. If the server closes it just as the request goes out, navi
[sends the request again](/guide/retries#replays-on-a-broken-connection) on a fresh one when that is safe.

::: details What navi checks
**HTTP/1.1.** An idle connection has to be quiet. navi looks at it when the response has been read and again right
before the next request, and closes it if the server has, or if anything at all is waiting to be read. HTTP/1.1 has no
request ids, so bytes that nobody asked for would otherwise pass for the answer to the next request.

The check cannot be airtight, since such bytes may also arrive just after it. Where one connection carries the requests
of different users and you do not trust the origin to answer each exactly once, send `Connection: close` or use HTTP/2,
where every frame names its stream.

**HTTP/2 and HTTP/3.** The server may send frames on an idle connection. The async clients read them as they come. The
sync client takes them in before it uses the connection again: it answers pings and settings, and closes the connection
if the server has closed it or sent a GOAWAY. An HTTP/3 connection whose negotiated idle timeout has passed, or is about
to, is replaced on every client.
:::

## HTTP/2 keepalive

The async clients check that a quiet HTTP/2 connection is alive while requests are running on it. After
`timeouts.h2KeepAlive` milliseconds without a frame they send a PING. If another interval passes in silence, they treat
the connection as dead and close it, so that its requests fail over instead of hanging. A
[WebSocket](/guide/websockets) over HTTP/2 raises `TimeoutError` then. The default is 20 seconds, and `0` turns it off.

## HTTP/2 windows

A window is how much the server may send ahead of what has been read.

```nim
config.h2StreamWindow = 256 * 1024       # per response: 16384 to 2^31-1; default 8 MiB
config.h2ConnWindow = 16 * 1024 * 1024   # per connection: 65535 to 2^31-1; default 1 GiB
```

`h2StreamWindow` is also what a [`stream()`](/guide/downloads) with a stalled reader can hold in memory. The default
suits a few fast downloads over a long distance. A proxy with hundreds of slow clients wants less: 200 stalled responses
can take up some 1.6 GB with the default, and 50 MB with 256 KiB. The price is speed, as one stream gets no more than a
window per round trip (256 KiB at 50 ms is 5 MB/s).

`h2ConnWindow` bounds what may be on its way for all streams of a connection together. navi gives this credit back as
the bytes arrive, read or not, so that one stalled stream does not hold up the others. It does not bound the memory they
use.

A value out of bounds raises a `ValueError` with the next request. A change applies to connections opened from then on.
The windows also hold for a WebSocket over HTTP/2. HTTP/3 has its own fixed ones.

## Happy Eyeballs

When a host has several addresses, as dual-stack hosts and CDNs do, navi races them
([RFC 8305](https://www.rfc-editor.org/rfc/rfc8305)). It alternates between IPv6 and IPv4, starts a new attempt about
every 250 ms and uses the first one that connects, so a dead address does not hold up the request. It tries 16 addresses
at most.

If the TLS handshake fails on the winner, navi races the remaining addresses. Over HTTP/3 it races the whole QUIC
handshake, certificate check included, because a UDP connect says nothing about whether the address answers.
