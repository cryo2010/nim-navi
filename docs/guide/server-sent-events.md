---
description: "Consume text/event-stream responses with automatic reconnection."
---

# Server-Sent Events

`sse()` opens a `text/event-stream` and gives you its events. If the connection drops, it reconnects by itself,
resends `Last-Event-ID` and honors the server's `retry:`.

::: code-group

```nim [sync]
let events = api.sse("https://example.com/events")
events.each(ev):
  echo ev.event, " #", ev.id, ": ", ev.data
  if ev.event == "done": break
events.close()
```

```nim [async]
let events = await api.sse("https://example.com/events")
events.each(ev):          # `each` awaits for you
  echo ev.event, " #", ev.id, ": ", ev.data
  if ev.event == "done": break
await events.close()
```

:::

Here `each` is a real loop, so `break`, `continue` and `return` work inside it. It is sugar over `next()`, which
returns an `Option[SseEvent]` that is `none` at the end of the stream.

The first response must be `200` with the type `text/event-stream`, or `sse()` raises.

## Options

Unlike the browser's `EventSource`, `sse()` accepts any method, headers and body:

```nim
let events = api.sse("https://example.com/chat", verb = POST,
                     headers = initHeaders({"content-type": "application/json"}),
                     body = $(%*{"prompt": "Hello"}))
```

| Parameter | Default | Meaning |
| --- | --- | --- |
| `verb`, `headers`, `body`, `params` | `GET`, empty | The request. `body` is a `string`. |
| `lastEventId` | `""` | Resume an earlier stream after this event. |
| `reconnect` | `true` | Reconnect after a drop. |
| `retryMs` | `3000` | The first reconnect delay, until the server sends a `retry:`. |
| `minRetryMs` | `100` | The least delay, even if the server asks for less. |
| `maxRetryMs` | `30000` | The longest delay. |
| `idleTimeoutMs` | `45000` | Treat the connection as dropped after this long without data. |
| `cancel` | `nil` | A [`CancelToken`](/guide/cancellation), which also covers the open stream. |

## Reconnecting

A connection that closes **without delivering an event** doubles the delay, up to `maxRetryMs`. One that
delivered an event resets it. With `minRetryMs` as the floor, a server that answers and closes at once is backed
off from rather than hammered, and a `retry: 0` cannot turn the stream into a busy loop.

The reconnect sends the id of the last event as `Last-Event-ID`, without blanks at its ends, which a header cannot
have. The `id` of the event keeps them.

## Closing

Call `close()` when you are done, so that the stream's connection is released. It does not touch the client's
other connections.

::: details What closing costs
- **Async clients**: an HTTP/1.1 connection that is still mid-body is closed, since a half-read response cannot
  be reused. On HTTP/2 and HTTP/3 the stream is reset and the shared connection stays up.
- **Sync client**: a stream closed in the middle closes its connection, on HTTP/2 too, because there is no
  background reader to drain the rest of it. A stream that ended by itself has already returned its connection,
  and `close()` does nothing.
:::

A server ends a stream for good by answering a reconnect with `204 No Content`: `next()` then returns `none`.
On the native clients a reconnect that can never succeed ends it too, and `next()` raises the error: a `ProtocolError`
when the server no longer speaks what `config.http` allows, or a `UrlError` for a redirect to something other than `http`
or `https`.

On the async clients `close()` also ends a `next()` that another task is waiting in, at once: it returns `none`, even
in the middle of a reconnect delay.

Closing the *client* ends its event streams: a `next()` that waits returns `none`, and nothing reconnects. On `navi/js`, `events.close()` returns
nothing, so leave out the `await`.

## Limits and timeouts

An event stream is open-ended, so four settings of the client do not apply to it: `maxResponseBytes`,
`timeouts.total`, `timeouts.attempt` and `timeouts.read`. `idleTimeoutMs` takes over from the last one, and also
bounds the opening, beside `timeouts.connect`: when either expires, `sse()` raises a `TimeoutError`. A single event is capped at
16 MiB. To bound a whole stream, count in your loop.

The rest of the client's live configuration does apply.

## Connections

A stream runs on the client you open it on. It uses that client's pool, cookie jar and TLS sessions, and what it
learns (a cookie, an `Alt-Svc` advertisement) lands there too. Opening more streams costs no extra handshake, and
an origin that the client knows to speak HTTP/3 is dialled over HTTP/3 from the first request.

::: details HTTP/2 on the async clients
An HTTP/2 connection has a single read timeout for all of its streams, and an event stream has to run without one.
So the async clients keep a second HTTP/2 connection per origin, which all of a client's event streams share. The
first stream to an origin costs one extra handshake, the later ones none.

Without a read timeout, the [PING keepalive](/guide/connection-pool#http-2-keepalive) is the only way to notice a
dead peer there. It therefore always runs on these connections: a client that set `timeouts.h2KeepAlive` to `0`
still gets the 20 s default on them.
:::

::: details HTTP/3
A stream shares the client's one QUIC connection. The size cap does not leak across: the event stream reads
without a limit, while your own requests on that connection still stop at `maxResponseBytes`.
:::

A stream of the sync client shares mutable state with its client (the pool, the cookie jar, the HTTP/3
connections), so use both from the same thread.

On `navi/js` events go through `fetch`, so any method and headers work there too.
