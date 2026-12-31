---
description: "Stream response bodies in constant memory, by pulling chunks or pushing them to a sink."
---

# Streaming downloads

A normal request keeps the whole body in memory. To process a large response as it arrives, stream it. There
are two ways:

| | Pull: `api.stream.get(url)` | Push: `api.get(url, sink = ...)` |
| --- | --- | --- |
| You get | A handle, as soon as the headers arrive | The response, once the body is done |
| Retries, middleware, errors on non-2xx | No | Yes |
| Redirects and digest auth | Yes | Yes |
| Use it to | Look at the headers before you decide | Save a response, with everything a normal request does |

## Pull with a handle

`api.stream.get` returns a handle. Its status and headers are there at once, and `each` pulls the body
chunk by chunk:

::: code-group

```nim [sync]
let res = api.stream.get("https://example.com/large")
if res.ok:
  let file = open("out.bin", fmWrite)
  res.each(chunk):
    file.write(chunk)
  file.close()
else:
  res.close()
```

```nim [async]
let res = await api.stream.get("https://example.com/large")
if res.ok:
  let file = open("out.bin", fmWrite)
  res.each(chunk):       # `each` awaits for you
    file.write(chunk)    # you can also await in here
  file.close()
else:
  await res.close()
```

:::

There is a proc for every verb (`api.stream.get`, `api.stream.post` and so on). They are sugar over
`api.stream(GET, url)`.

- **Read it to the end, or `close` it.** An open handle holds its connection. Reading the whole body returns
  the connection to the [pool](/guide/connection-pool). The native handles also close when they are
  destroyed, but on `navi/js` nothing does that for you.
- **You cannot `break` out of `each`.** Its body runs as a proc, so `break`, `continue` and `return` do not
  reach the loop. To stop early, raise from the body, which closes the connection. Later reads raise that error
  again (while you are still in the `except` it may arrive as an `IOError` with the original as its `parent`, if it
  is of a type of your own). For a loop you control,
  call `readChunk` until it returns `""`:

  ```nim
  let res = api.stream.get(url)
  while true:
    let chunk = res.readChunk()
    if chunk.len == 0: break          # end of body
    if not wanted(chunk): break
  res.close()
  ```

- **Chunks are yours.** A chunk is a `string` that navi moves out of its read buffer without a copy. On
  `navi/js` it is a `seq[byte]`.
- **Trailers come last.** `res.trailers` is empty until the body has been read to its end, and always on
  `navi/js`.

To pass the body to a proc instead of a block, use `res.drain(sink)`.

## Push with a sink

Give a request a `sink`, and navi hands it the body of the final response chunk by chunk. All of the usual
behavior stays: redirects, retries, digest auth, middleware and errors on non-2xx.

::: code-group

```nim [sync]
let file = open("out.bin", fmWrite)
let res = api.get(url, sink = proc(chunk: string) = file.write(chunk))
file.close()
echo res.status   # res.body is ""
```

```nim [async]
let res = await api.get(url, sink = proc(chunk: string): Future[void] {.async.} =
  await store.write(chunk))
echo res.status   # res.body is ""
```

:::

### Stopping early

A sink that returns a `bool` can end the download. On `false` the request returns normally, with
`res.bodyTruncated` set:

```nim
let file = open("out.bin", fmWrite)
let res = api.get(url, sink = proc(chunk: string): bool =
  file.write(chunk)
  file.getFilePos() < 10_000_000)   # stop after 10 MB
file.close()

if res.bodyTruncated: echo "stopped early"
```

### What reaches the sink

Only the body of the response that you get back. A redirect, a digest challenge or a status that is retried
never does. A response that raises `HttpError` does not either: its body is in `e.response.body`. Responses
without a body (`HEAD`, 204, 304) do not call the sink. Compressed bodies are decoded first.
A response from middleware, such as a hit in `mw.cache`, reaches the sink in one call.

::: info
Over HTTP/3 the sink gets the whole body in one call, or, if it is compressed, in the pieces it decodes to. HTTP/1.1 and HTTP/2 deliver it as it arrives.
:::

## Backpressure

A slow consumer slows the server down, instead of piling up the body in memory. Over HTTP/2, navi gives the
stream more room only once you have taken a chunk, so that one stream stalls while the others on the
connection keep going. Over HTTP/1.1, navi stops reading and TCP does the rest.

[`h2StreamWindow`](/guide/connection-pool#http-2-windows) sets how much an HTTP/2 stream may have waiting for
you. [`maxResponseBytes`](/guide/responses#size-limits) applies to streams too, chunk by chunk.

## Fairness on the event loop

A fast download does not hold the event loop of an async client. Reads and writes give the loop a turn after
a time slice of 2 ms without waiting, and the HTTP/2 reader does so every 64 KiB, so uploads, WebSockets and
other requests keep running beside it.

::: details Tuning and limits
[`-d:naviFairSliceUs`](/reference/build-flags) changes the slice, in microseconds. A smaller one hands the
loop back more often for an extra poll per slice. A larger one favors the throughput of a single transfer.

The slice is checked when a read starts or a write ends, so one large buffered write still runs to
completion: a request body held in memory is encrypted in a single call. HTTP/3 reads are bounded by a number
of datagrams instead.

`fairYield()`, exported by `navi/asyncdispatch` and `navi/chronos`, runs the same check. Await it in your own
loops over work that can complete without waiting.
:::
