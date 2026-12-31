---
description: "The sync, asyncdispatch, chronos and JavaScript clients, and where they differ."
---

# Choosing a client

All four clients share the same API. The import decides which one you get:

| Import | Style | Call site | Engine |
| --- | --- | --- | --- |
| `import navi` | sync | `let r = api.get(url)` | blocking sockets |
| `import navi/asyncdispatch` | async | `let r = await api.get(url)` | `std/asyncdispatch` |
| `import navi/chronos` | async | `let r = await api.get(url)` | `chronos` |
| `import navi/js` | async | `let r = await api.get(url)` | `fetch` (browser or Node) |

Import exactly one of them per program.

::: tip Sharing code with JavaScript
When compiled with `nim js`, `navi/asyncdispatch` and `navi/chronos` fall back to the `navi/js` client,
so the same source builds for both targets.
:::

## Capability matrix

| Capability | `navi` | `navi/asyncdispatch` | `navi/chronos` | `navi/js` |
| --- | :---: | :---: | :---: | :---: |
| HTTP/2 | ✓ | ✓ | ✓ | runtime |
| HTTP/3 | opt-in | opt-in | opt-in | runtime |
| Concurrent multiplexing | `parallel()` | transparent | transparent | runtime |
| TLS engine | OpenSSL | OpenSSL | OpenSSL | runtime |
| Custom CA (`caFile`) | ✓ | ✓ | ✓ | runtime |
| Client certificate (mTLS) | ✓ | ✓ | ✓ | ✗ |
| Max TLS version | system | system | system | runtime |
| Keep-alive and connection pool | ✓ | ✓ | ✓ | ✗ |
| Streaming upload | ✓ | ✓ | ✓ | buffered |
| `Expect: 100-continue` | ✓ | ✓ | ✓ | ✗ |
| Streaming download, pull | ✓ | ✓ | ✓ | ✓ |
| Streaming download, push (`sink =`) | ✓ | ✓ | ✓ | ✓ |
| Full-duplex upload | ✓ (one thread) | ✓ | ✓ | buffered |
| Cookie jar | ✓ | ✓ | ✓ | ✓ |
| Proxy (HTTP, HTTPS, SOCKS5) | ✓ | ✓ | ✓ | ✗ |
| Unix domain sockets | ✓ | ✓ | ✓ | ✗ |

- **opt-in**: needs a [`-d:naviHttp3`](/guide/installation#http-3) build, then used transparently
  through `Alt-Svc`.
- **runtime**: provided by the browser or Node rather than by navi.
- **buffered**: a streamed request body is accepted, but drained and sent as one body, because `fetch`
  cannot reliably stream one.

## Sync

The sync client blocks the calling thread. One client belongs to one thread at a time. It cannot have
several requests in flight, but [`parallel()`](/guide/http2-and-http3#parallel-on-the-sync-client) sends
a batch over one HTTP/2 connection.

If your program has threads that use https, let them finish (`joinThread`) before the program ends. When it exits,
by `quit()` or by the end of the main thread, OpenSSL frees its global state, and a thread that is still in a TLS
call can then crash. That goes for a client of any kind, in any thread but the one that exits.

## asyncdispatch and chronos

Requests that run concurrently to the same origin share one HTTP/2 connection without any extra code.

`navi/chronos` runs OpenSSL over its transport rather than its bundled BearSSL, so `https` needs
`-d:ssl` there too. That gives it full TLS parity with the other native clients: ALPN and HTTP/2, TLS 1.3,
cipher selection, mTLS and session resumption.

## JavaScript

`import navi/js` compiles with `nim js` and runs over the runtime's `fetch` and `WebSocket`:

```nim
import navi/js

proc main() {.async.} =
  let api = newNavi()
  api.config.prefixUrl = "https://api.example.com"
  let user = await api.get("users/42")
  echo user.data["name"].getStr

discard main()   # a browser or Node runs the returned Promise
```

The platform owns TLS, protocol negotiation and decompression. navi keeps request building,
[retries](/guide/retries), errors on non-2xx and [middleware](/guide/middleware). That has some
consequences:

- There is no connection pool, and `res.httpVersion` is empty because `fetch` does not expose it. Treat
  `""` as "unknown".
- Streamed chunks are `seq[byte]` instead of `string`, since they come from a JS `Uint8Array`.
- Streamed request bodies are buffered before they are sent.
- Cookies persist without any configuration. In a browser its store handles them. On a runtime without
  one (Node, Deno, Bun, Workers) navi keeps its own jar.
- Redirects follow the same line: a browser follows them out of sight and ignores `maxRedirects`, elsewhere
  navi does it as on the native clients.
- A WebSocket wraps the native one, so custom handshake headers are ignored and the runtime handles
  ping/pong.
- `config.proxy` and `config.unixSocket` raise a `ValueError`. Configure a proxy in the runtime.

### What the runtime decides

`fetch` and `WebSocket` keep some things to themselves. navi cannot change these, and a server that you do not trust may
make use of them:

- `fetch` ignores a `Host` header of yours.
- A compressed body that is cut off can look complete: with Node, one in gzip or deflate ends early without an error,
  and one in brotli is empty.
- `ws.close()` returns at once, but the connection stays until the peer has answered. One that never does keeps a Node
  program running, and there is no `ws.abort()`. End such a program with `process.exit`.
- The runtime reads a WebSocket as fast as the peer sends, whether or not you `receive`. A peer that floods you fills
  the memory, and `maxMessageBytes` does not prevent it.
- What a peer does against the WebSocket protocol, such as text that is not UTF-8 or a reserved opcode, is reported as a
  close with code 1006 and not as an error.
- Node's `WebSocket` ends the whole program if the server selects a subprotocol, since none was offered. navi prevents
  that, and `websocket()` raises an `IOError`, unless your program has put another class in the place of `WebSocket`.
