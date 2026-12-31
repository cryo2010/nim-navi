---
description: "Every field of NaviConfig with its type and default."
---

# Configuration

Every client has a live `config`:

```nim
let api = newNavi()
api.config.prefixUrl = "https://api.example.com"
```

Or build one first with `initNaviConfig()`, which sets the safe defaults, and pass it to `newNavi`. The client gets a
copy.

```nim
var config = initNaviConfig()
config.prefixUrl = "https://api.example.com"
config.tls.minVersion = tls12
let api = newNavi(config)
```

::: warning Set connection options first
`tls`, `http` and the pool sizes are bound when the client is created or a connection opens.
Changing them on a live client has no reliable effect, so pass them to `newNavi`. The other fields apply from the next
request on: a call keeps the settings it began with, through its retries, redirects and middleware.
:::

## Requests

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `prefixUrl` | `string` | `""` | Base URL that relative targets are appended to. A query in it goes with every request. |
| `headers` | `Headers` | empty | [Headers](/guide/requests#headers) sent with every request. |
| `auth` | `Auth` | none | [Credentials](/guide/authentication) for every request, from `basicAuth`, `bearerAuth` or `digestAuth`. |
| `middleware` | `seq[NaviMiddleware]` | `@[]` | [Steps](/guide/middleware) that wrap each request. |
| `maxRedirects` | `int` | `20` | [Redirects](/guide/requests#redirects) to follow. `0` disables them. No effect in a browser. |
| `expectContinueMs` | `int` | `0` | How long to wait for a [`100 Continue`](/guide/uploads#ask-before-sending) before sending an HTTP/1.1 body, in ms. `0` disables it. |

## Responses

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `throwHttpErrors` | `bool` | `true` | Raise [`HttpError`](/guide/errors) on a non-2xx response. |
| `decompress` | `bool` | `true` | [Decode](/guide/responses#decompression) `gzip`, `deflate`, `br` and `zstd` bodies. |
| `maxResponseBytes` | `int` | `0` | [Largest body](/guide/responses#size-limits) to accept, in bytes. `0` is unlimited. |

## Retries

See [Retries](/guide/retries).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `retry.limit` | `int` | `2` | Attempts after the first. `0` disables retries. |
| `retry.methods` | `set[HttpVerb]` | `{GET, HEAD, PUT, DELETE, OPTIONS}` | Verbs that may be retried. |
| `retry.statuses` | `seq[int]` | `@[408, 413, 429, 500, 502, 503, 504]` | Statuses that trigger a retry. |
| `retry.maxDelay` | `int` | `10000` | Longest wait between attempts, in ms. `0` retries at once. |
| `retry.noReplay` | `bool` | `false` | Never re-send a request that [failed without an answer](/guide/retries#at-most-once), whatever `retry.limit` is. Raise the error instead. |

## Timeouts

In milliseconds; `0` disables one. See [Timeouts](/guide/timeouts).

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `timeouts.connect` | `int` | `0` | Name lookup, TCP connect and TLS handshake. |
| `timeouts.read` | `int` | `0` | Waiting for data, or for the peer to take some. On HTTP/2 the expiry ends the whole connection. |
| `timeouts.attempt` | `int` | `0` | One attempt. Retryable. |
| `timeouts.total` | `int` | `0` | The whole request, with retries and redirects. |
| `timeouts.h2KeepAlive` | `int` | `20000` | [PING interval](/guide/connection-pool#http-2-keepalive) of an HTTP/2 connection with running requests. asyncdispatch and chronos only. |

## Connections

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `http` | `set[HttpVersion]` | `{H1, H2}` | [Protocols](/guide/http2-and-http3#choosing-protocols) to negotiate. `{H1, H2, H3}` in a `-d:naviHttp3` build. |
| `proxy` | `string` | `""` | [Proxy](/guide/proxies) URL. `""` uses the environment variables. |
| `unixSocket` | `string` | `""` | [Socket path](/guide/unix-sockets) to dial instead of TCP. |
| `maxIdleConnsPerHost` | `int` | `0` | Idle [pooled connections](/guide/connection-pool) per origin. `0` means 8. |
| `maxIdleConns` | `int` | `0` | Idle pooled connections overall. `0` is unlimited. |
| `idleConnTimeout` | `int` | `0` | Close a connection after this many ms idle (sync: with the next request). `0` means never. |
| `h2StreamWindow` | `int` | `0` | HTTP/2 [receive window](/guide/connection-pool#http-2-windows) per stream, in bytes. `0` means 8 MiB. |
| `h2ConnWindow` | `int` | `0` | HTTP/2 receive window per connection, in bytes. `0` means 1 GiB. |

## TLS

See [TLS](/guide/tls) and [Client certificates](/guide/client-certificates).

### Verification

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `tls.caFile` | `string` | `""` | CA bundle that **replaces** the system's roots. `""` uses the system's trust store. |
| `tls.caBundle` | `string` | `""` | PEM text of CA certificates that are **added** to the trust store. |
| `tls.pinnedKeys` | `seq[string]` | `@[]` | SPKI SHA-256 pins, in base64. The server's key must match one. |
| `tls.verifyCallback` | `proc(leafDer: string): bool` | `nil` | Runs after the standard checks. Returns whether to accept the certificate. |
| `tls.insecureSkipVerify` | `bool` | `false` | Skip the chain and host name checks. For tests only. |

### Client certificate

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `tls.pkcs12File` | `string` | `""` | PKCS#12 bundle with certificate, key and chain. |
| `tls.certPem` | `string` | `""` | Certificate as PEM text. |
| `tls.keyPem` | `string` | `""` | Private key as PEM text. `""` uses `certPem`. [Secret](/guide/client-certificates#clearing-the-key-from-memory). |
| `tls.certFile` | `string` | `""` | Certificate file, PEM or DER. |
| `tls.keyFile` | `string` | `""` | Private key file. `""` uses `certFile`. |
| `tls.password` | `string` | `""` | Password of the key or the PKCS#12 bundle. [Secret](/guide/client-certificates#clearing-the-key-from-memory). |

### Protocol

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `tls.minVersion` | `TlsVersion` | `tlsDefault` | Lowest TLS version to negotiate. |
| `tls.maxVersion` | `TlsVersion` | `tlsDefault` | Highest TLS version to negotiate. |
| `tls.cipherSuites` | `string` | `""` | TLS 1.3 cipher suites, separated by colons. `""` is the library's default. |
| `tls.ciphers` | `string` | `""` | Ciphers up to TLS 1.2, separated by colons. `""` is the library's default. |
| `tls.resumeSessions` | `bool` | `true` | Resume TLS sessions on later connections. |

## Deriving a client

`extend` makes a new client from an existing one. The new one has its own connection pool and cookie jar.

```nim
var admin = initNaviConfig()
admin.prefixUrl = "https://admin.example.com"
admin.auth = bearerAuth("admin-token")

let adminApi = api.extend(admin)
```

It takes `prefixUrl`, `auth` and `proxy` from the config you pass if they are set, always takes its `http`, adds its
`headers` to the parent's and appends its `middleware`. All other settings come from the parent.

## On JavaScript

`navi/js` has the same config, but the runtime owns the connection. `tls`, `http`, `decompress`, `expectContinueMs`,
`timeouts.connect`, `timeouts.read` and everything about pooling have no effect. `proxy` and `unixSocket` raise a
`ValueError`. In a browser `fetch` follows redirects by itself, so `maxRedirects` has no effect there.
