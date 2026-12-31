---
description: "Read a response while the request body is still being sent."
---

# Full duplex

`request()` returns once the exchange is over. `stream()` takes a body too, and returns as soon as the
response *headers* arrive, which may be long before the upload ends. The rest of the body goes out while you
read the response. This works over HTTP/1.1, HTTP/2 and HTTP/3, and it is what a gateway or an RPC client
needs:

```nim
proc forward(inbound: Inbound) {.async.} =
  let res = await api.stream.post("https://origin.example/rpc",
    headers = inbound.headers,
    body = proc(): Future[string] {.async.} = return await inbound.nextChunk(),
    trailersAtEnd = proc(): Headers = inbound.trailers)   # known only at the end

  await inbound.reply(res.status, res.headers)     # all but Connection and Transfer-Encoding
  res.each(chunk):
    await inbound.write(chunk)
  await inbound.finish(res.trailers)

  if not res.bodySent:
    echo "the origin answered without taking the whole body"
```

`body` takes the same types as in a [normal request](/guide/requests#bodies).

A gateway must not pass on `Connection`, the fields it names, `Keep-Alive` and `Transfer-Encoding`: they are about
the connection to the origin. `Content-Encoding` and `Content-Length` fit the
[decoded body](/guide/responses#decompression).

## Trailers

Pass `trailers` for the fields you know up front. `trailersAtEnd` is called once, after the producer has
reported the end of the body. The response's own trailers are in `res.trailers` once you have read it to the
end.

## Guarantees

**Backpressure runs both ways.** navi asks the producer for a chunk only once the one before it has gone out
(over HTTP/3, once fewer than 1 MiB are in flight), and it reads the response as fast as you consume it.

**A body cut short never looks complete.** When the producer raises, its error comes out of `stream()` or of
the read in progress. The server sees an aborted request: a closed connection without the last chunk on
HTTP/1.1, a stream reset on HTTP/2 and HTTP/3.

**A response that ends first ends the exchange.** You get all of it, and the rest of the upload is cancelled.
`res.bodySent` stays `false`: a complete response alone does not tell you that the server took the whole body.

**An error is not an end.** Once a read has raised, every later one raises that error too. `""` only ever
means that the body is complete, or that you closed the handle.

**Nothing is replayed behind your back.** Once the producer has been asked for its first chunk, the request is
not sent again: not on a stale connection and not for a digest challenge, and a 307 or 308 is handed to you as
it is. If the server answers before that, the redirect is followed and its target gets the whole body.

## Stopping

`close`, a [`CancelToken`](/guide/cancellation), `timeouts.total` and `timeouts.attempt` stop the upload as well as
the download, whether or not you are reading at that moment.

On chronos the producer's pending chunk is cancelled. asyncdispatch cannot cancel, so there it is dropped when
it arrives.

::: warning Close a handle you give up on
A producer written in the proc that holds the handle shares its environment and keeps it alive, so the handle
is not cleaned up by itself.
:::

## Read timeouts

`timeouts.read` bounds the wait for the server:

- **On HTTP/1.1** it does not run while the producer is the slow one.
- **On HTTP/2** it covers the whole connection. Leave it off, or set it above the longest pause of your
  producer.

navi learns that a slow server has taken data only in steps of a megabyte or two, so allow for that much at the
slowest rate you expect. The timeout runs from the last bytes the *system* took. It may go on taking some for a
few seconds after the server has stopped reading, until its buffers are full, as Windows does.

::: details Servers that answer early and close
Such a server should read on for a moment first (RFC 9112, 9.6). If it does not, its reset ends the upload. An
answer that navi has read by then is good. One that it has not read is discarded by Windows, and often lost over
TLS elsewhere. The call then fails as it does for any broken connection.
:::

## Sync and JavaScript

The **sync** client has no background task. The thread that reads the response also sends the body, a step at a
time, so the upload moves only while you are inside `readChunk`, `drain` or `each`. A producer that blocks holds
up the response too.

On **`navi/js`** the body is buffered and sent before the response starts, and trailers are rejected.
