---
description: "Stream request bodies from a producer or iterator, and ask before sending with 100-continue."
---

# Streaming uploads

Pass a producer as the `body`, and navi sends it chunk by chunk without ever holding all of it. On HTTP/1.1
it uses chunked transfer-encoding.

## Producers

A producer is a proc that returns the next chunk, or `""` at the end of the body:

```nim
let file = open("big.bin")
defer: file.close()

discard api.post("https://example.com/upload", body = proc(): string =
  result = newString(64 * 1024)
  result.setLen(file.readChars(result)))
```

Each chunk is on its way before navi asks for the next, so a producer may take its time. On HTTP/1.1 each is a
write of its own, so return chunks of 16 KiB or more when throughput matters.

## Iterators

A closure iterator ends when it finishes rather than with an empty chunk. An empty chunk in the middle is
skipped and cannot cut the upload short:

```nim
let parts = iterator (): string {.closure.} =
  for part in ["hello ", "", "streaming ", "world"]:
    yield part

discard api.post("https://example.com/upload", body = parts)
```

## Async producers

On `navi/asyncdispatch` and `navi/chronos` a producer can await its chunks. This pipes a download into an
upload in constant memory:

```nim
let src = await api.stream.get("https://example.com/big")

discard await api.put("https://example.com/upload",
  body = proc(): Future[string] {.async.} = return await src.readChunk())
```

The sync client has no event loop and rejects an async producer at compile time.

::: info Where the body is buffered
`navi/js` collects the whole body before it sends it, because `fetch` cannot stream one. So does a
`request()` with an async producer over HTTP/3; [`stream()`](/guide/full-duplex) has no such limit.

A Nim `string` takes eight bytes for each byte on `navi/js`, and navi needs one of the whole body beside yours. So count
on ten to twenty times the size of a large upload.
:::

## Replays

A producer cannot rewind. navi sends such a request once: it does not retry it, follow a 307 or 308 with it,
or answer a digest challenge with it, and `navi/js`, which collects the body first, does not either. A body that you
pass as a whole can be sent again.

## Ask before sending

A server may refuse a large upload because it is too big, unauthorized or of the wrong type. Without a
check, the whole body is wasted before the refusal arrives. With `expectContinueMs`, navi sends
`Expect: 100-continue` and waits up to that many milliseconds for the server's go-ahead:

```nim
api.config.expectContinueMs = 1_000   # 0, the default, turns this off

let res = api.post("https://example.com/upload", body = producer)
```

| The server | What happens |
| --- | --- |
| sends `100 Continue` | navi sends the body, also if a final status comes right behind it. |
| sends another interim response, such as `103 Early Hints` | navi goes on waiting, within the same timeout. |
| sends a final status, such as 413 or 401 | navi never sends the body or calls the producer. You get that response, and the connection is not reused. |
| stays silent | navi sends the body after the timeout (RFC 9110, 10.1.1). A late `100` is ignored. |
| sends `417 Expectation Failed` | You get that response. navi does not retry without the header, as a streamed body cannot be replayed. Set `expectContinueMs = 0` for such a server. |

This applies only to requests with a body and only on **HTTP/1.1**. HTTP/2 and HTTP/3 have flow control and
never send the header, and it is not available on `navi/js`.

::: details Setting the header yourself
navi does not duplicate an `Expect: 100-continue` that you set. You still need `expectContinueMs` for navi to
*wait*. Any other `Expect` value is sent as you wrote it and never waited on, since no server answers it with
a `100`.
:::
