---
description: "Complete example programs and Docker demos."
---

# Examples

The programs on this page come straight from the
[`examples`](https://github.com/cryo2010/nim-navi/tree/main/examples) folder of the repository. To run one, clone it and
compile the file:

```sh
git clone https://github.com/cryo2010/nim-navi
cd nim-navi
nim c -r examples/basics/https_get.nim
```

## Concurrent requests

Several requests over one HTTP/2 connection:

::: code-group

<<< ../examples/concurrency/async_multiplex.nim [asyncdispatch]

<<< ../examples/concurrency/parallel.nim [sync]

:::

## Files

Both programs start a local server, so they run without a network.

::: code-group

<<< ../examples/streaming/download_file.nim [Download to a file]

<<< ../examples/streaming/upload_file.nim [Upload from a file]

:::

## Middleware

::: code-group

<<< ../examples/middleware/caching.nim [Cache]

<<< ../examples/middleware/rateLimit.nim [Rate limit]

<<< ../examples/middleware/concurrencyLimit.nim [Concurrency limit]

:::

## WebSocket echo

Start the server from the same folder first: `nim c -r examples/websocket/echo_server.nim`.

::: code-group

<<< ../examples/websocket/sync.nim [sync]

<<< ../examples/websocket/asyncdispatch.nim [asyncdispatch]

<<< ../examples/websocket/chronos.nim [chronos]

:::

The [folder](https://github.com/cryo2010/nim-navi/tree/main/examples/websocket) also has `wss` versions and a browser
client built with `navi/js`.

## Docker demos

Each demo brings its own server and runs with `docker compose`:

| Demo | Shows |
| --- | --- |
| [hello](https://github.com/cryo2010/nim-navi/tree/main/demos/hello) | `navi/js` on Node with a middleware, against a FastAPI server |
| [sse](https://github.com/cryo2010/nim-navi/tree/main/demos/sse) | An event stream that drops midway and reconnects |
| [streaming](https://github.com/cryo2010/nim-navi/tree/main/demos/streaming) | A file streamed up and down over HTTP/2, checked by its hash |
| [websocket](https://github.com/cryo2010/nim-navi/tree/main/demos/websocket) | Every client against a WebSocket echo server, and `navi/js` in the browser |
