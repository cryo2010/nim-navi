---
description: "Bound the whole request, a single attempt, the connect or a stalled read."
---

# Timeouts

All timeouts are in milliseconds and off (`0`) by default. When one expires, the request raises
`TimeoutError`.

```nim
api.config.timeouts.total = 5_000   # the whole request, retries included
```

| Field | Bounds | Clients |
| --- | --- | --- |
| `timeouts.connect` | Name lookup, TCP connect and TLS handshake | native |
| `timeouts.read` | Waiting for the next response chunk, or for the peer to take more data | native |
| `timeouts.attempt` | One attempt, with its redirect hops | all |
| `timeouts.total` | The whole request, with retries, backoff and redirects | all |
| `timeouts.h2KeepAlive` | [HTTP/2 PING interval](/guide/connection-pool#http-2-keepalive), 20 s by default | asyncdispatch, chronos |

A sensible set for a server that might stall:

```nim
api.config.timeouts.connect = 2_000
api.config.timeouts.read    = 5_000
api.config.timeouts.total   = 30_000
```

`total` is one deadline for the whole call: a [middleware](/guide/middleware) that calls `next` again does not get
more time, and the requests of a `parallel()` batch share it.

The async clients enforce `total` with an outer guard that aborts the IO in flight. The sync client checks
it at each connect and read. On `navi/js` only `total` and `attempt` apply, because `fetch` hides the other
phases. `total` bounds the opening of a WebSocket there too.

## Per attempt

`timeouts.attempt` bounds a single attempt. Unlike `total`, which is final, it is retryable: navi abandons
the slow attempt and [tries again](/guide/retries) on a fresh connection, while `total` still caps the
whole request.

```nim
api.config.timeouts.attempt = 2_000    # give up on one try after 2 s and retry
api.config.timeouts.total   = 10_000   # but never spend more than 10 s overall
```

The budget for one try is the smaller of `attempt` and what is left of `total`. All requests of a try share it: a
redirect hop, or the answer to a digest challenge, gets what the ones before it have left.

A `stream()` is a single attempt, from the connect to the end of its body, and it is not retried. So `attempt` ends it
just as `total` does: leave both off, or set them on a client of their own, for downloads that may take long. An
[SSE stream](/guide/server-sent-events#limits-and-timeouts) ignores both. Opening a
[WebSocket](/guide/websockets) is a single attempt too, bounded by the smaller of the two.

## Name lookups

A host name is looked up on a thread, so a name server that does not answer cannot outlast your timeouts or
hold up the event loop. The lookup itself cannot be stopped: it ends in the background, and later requests for
the same name share it. A program built with `--threads:off` has no such threads. There a lookup blocks until
the system gives up, whatever the timeouts are.

## What a timed-out request leaves behind

On the async clients the operation in flight ends: the HTTP/1.1 connection is closed or the HTTP/2 stream
reset, and nothing more of the request is sent. The server may still act on what it had received by then.
If several requests to one origin are waiting for the same connect, it goes on for the others.

After an `attempt` timeout, new requests, the retry included, no longer use that HTTP/2 or HTTP/3
connection, since its server may be stuck. What others have under way on it can finish.

## Read timeouts in detail

`timeouts.read` measures silence, not the length of the response. How that works out depends on what you
are doing:

- **Sending.** It also ends a request, or a WebSocket send, whose data the peer has stopped taking. The
  wait for an answer starts once the peer's system has taken all of the upload. navi can see that on Linux
  and macOS; elsewhere the wait starts with the last write.
- **HTTP/2.** It is one bound per *connection*, taken from the config that opened it. A whole `read`
  without an inbound byte means the peer has gone dark, so navi retires the connection, and the requests
  that waited on it raise `TimeoutError`. As with any other timeout, only
  [`retry.limit`](/guide/retries) allows another attempt. It runs while somebody waits for the server:
  a download that you do not read from for a while does not end. If requests give up sooner, by `total` or a
  cancel, a connection that has been silent for that long gets no new ones. A peer that answers PINGs but never
  the request is caught by `total` or `attempt`.
- **HTTP/3.** It bounds each request by itself.
- **WebSockets.** It ends a `receive` when nothing has arrived for that long, however much you send in the
  meantime. Nothing is lost and the socket stays open: the next `receive` goes on where this one stopped.
  Over HTTP/2 on the async clients the bound is the connection's, which ends. A WebSocket that nobody
  receives from, or waits to send on, stays open on every protocol.
- **Handshakes.** It does not bound one, on TCP or QUIC. Use `connect`.

::: tip Leave room for slow peers
A peer's system announces that it can take more data in steps of up to about 1 MB, and nobody can see what
its application has not read yet. Keep `read` longer than the slowest peer you accept needs to work through
one step and answer.
:::

## Connecting over HTTP/3

`timeouts.connect` bounds the QUIC handshake. If it is not set, the handshake may take half of what
`attempt` and `total` leave, so that on a network that drops UDP the request can still fall back to HTTP/2
or HTTP/1.1 in time. With none of the three set, the limit is 30 seconds.

The open of a WebSocket over HTTP/3, with the server's answer, gets `connect` or `total`, whichever is less.
`read` bounds each wait for the server after the handshake.

::: info
Every timeout is cut to about 24 days, so a very large number means "practically never"; a negative one is
`0`, no limit.
:::
