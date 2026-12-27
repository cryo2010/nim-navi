---
description: "What navi is and what it supports."
---

# Introduction

navi is a fast HTTP/1.1-3 client for Nim with TLS, streaming, SSE and WebSockets. It has one API and
four interchangeable clients, for sync, `std/asyncdispatch`, `chronos` and JavaScript. You pick one
with an import.

```nim
import navi

let api = newNavi()
api.config.prefixUrl = "https://api.example.com"

let user = api.get("users/42").data
echo user["name"].getStr
```

Ready to try it? [Install navi](/guide/installation), then follow the [quick start](/guide/quick-start).

## Features

### Protocols

- **HTTP/1.1 and HTTP/2** over IPv4 and IPv6, negotiated with ALPN and falling back to HTTP/1.1
  (RFC 9110, 9112, 9113).
- **[HTTP/2 multiplexing](/guide/http2-and-http3#multiplexing)**: concurrent async requests share a
  single connection.
- **[HTTP/3](/guide/http2-and-http3#http-3)** over QUIC, opt-in with `-d:naviHttp3`, with automatic
  `Alt-Svc: h3` upgrades (RFC 9000, 9114, 7838).
- **[WebSockets](/guide/websockets)** with fragment reassembly, message streaming, automatic
  ping/pong and keepalive (RFC 6455).
- **[Server-Sent Events](/guide/server-sent-events)** with transparent reconnection (WHATWG
  `EventSource`).

### Requests and responses

- **[Streaming](/guide/downloads)** uploads and downloads with backpressure, and
  [full-duplex](/guide/full-duplex) exchanges.
- **[Retries](/guide/retries)** with capped exponential backoff, honoring `Retry-After`.
- **[Redirects](/guide/requests#redirects)** with method rewrites, stripping `Authorization` and
  `Proxy-Authorization` across origins.
- **[Errors on non-2xx](/guide/errors)** by default, with an opt-out.
- **[Decompression](/guide/responses#decompression)** of gzip, deflate, brotli and zstd responses.
- **[Charset decoding](/guide/responses#text-and-charsets)**: `res.text` handles UTF-8, US-ASCII,
  Latin-1, Windows-1252 and UTF-16 LE/BE.
- **[Cookies](/guide/cookies)**: automatic, per client and per domain, with expiration (RFC 6265).
- **[Middleware](/guide/middleware)**: onion-style steps that modify, observe or short-circuit
  requests.

### Connections and security

- **[TLS](/guide/tls)** on all clients with certificate verification: custom and in-memory CAs, mTLS,
  version and cipher pinning, and SPKI certificate pinning.
- **[Authentication](/guide/authentication)**: Basic, Bearer and Digest with MD5 or SHA-256 (RFC 7617,
  6750, 7616).
- **[Proxies](/guide/proxies)**: HTTP, HTTPS and SOCKS5, with credentials (RFC 1928).
- **[Connection pool](/guide/connection-pool)** with keep-alive, per-host and global idle caps and
  idle-timeout eviction.
- **[Happy Eyeballs](/guide/connection-pool#happy-eyeballs)** address racing for fast connects (RFC 8305).
- **[Timeouts](/guide/timeouts)** per phase: connect, read, attempt and total.
- **[Unix domain sockets](/guide/unix-sockets)**: dial a socket path instead of TCP.

The four clients differ in a few places. The [capability matrix](/guide/choosing-a-client#capability-matrix)
lists them.

## Thanks

- [ky](https://github.com/sindresorhus/ky) by Sindre Sorhus, whose minimalist API shaped navi's
  request surface.
- [nghttp2](https://nghttp2.org/), the reference HTTP/2 server navi is tested against, and the source
  of the [HPACK test corpus](https://github.com/http2jp/hpack-test-case) (via
  [http2jp](https://github.com/http2jp)).
- [dart-archive/http2](https://github.com/dart-archive/http2) for the RFC 7541 Huffman decoding table
  (BSD-licensed).
