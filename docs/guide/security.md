---
description: "What navi protects by default, what you should configure, and how to report a vulnerability."
---

# Security model

navi is secure by default. It treats everything it receives from the network as hostile input, and it does not send
`Authorization`, proxy credentials or cookies to an origin they were not meant for.

## On by default

- The certificate chain and the host name are [verified](/guide/tls) on every connection.
- `Authorization` and `Proxy-Authorization` are dropped when a redirect leaves the origin, and cookies are matched anew
  for each hop.
- At most 20 redirects are followed, and only idempotent requests are [retried](/guide/retries). A `Retry-After` is
  clamped to `retry.maxDelay`.
- Response headers and HTTP/2 framing have fixed limits, and HTTP/2 server push is disabled.
- A body that ends with the connection is refused over https if TLS was not shut down properly, so a truncated response
  never looks complete.
- WebSocket masking keys and nonces come from the operating system's secure random source.

## Yours to configure

There is no safe default for these, because they depend on what you talk to:

| Setting | Why |
| --- | --- |
| [`maxResponseBytes`](/guide/responses#size-limits) | Without it a server can send any amount, compressed bombs included. |
| [`maxMessageBytes`](/guide/websockets#limits) | The same for WebSocket messages. |
| [`timeouts`](/guide/timeouts) | Without them a stalled server can hold a request forever. |
| [`tls.minVersion`](/guide/tls#tls-versions), [`tls.pinnedKeys`](/guide/tls#pinning-a-public-key) | Narrow what the client accepts. |

For a server you do not trust, start from this:

```nim
var config = initNaviConfig()
config.maxResponseBytes = 5 * 1024 * 1024
config.maxRedirects     = 0        # look at each redirect yourself
config.retry.limit      = 0
config.timeouts.connect = 3_000
config.timeouts.read    = 5_000
config.timeouts.total   = 20_000
let api = newNavi(config)
```

The [hardening guide](https://github.com/cryo2010/nim-navi/blob/main/HARDENING.md) has more recipes and explains every
control.

::: warning Validate URLs that come from outside
navi connects to any URL you give it and follows redirects wherever they point. If users can influence a URL, check the
destination first, or they can reach your internal services (SSRF).
:::

::: warning Custom credential headers follow redirects
Only `Authorization`, `Proxy-Authorization`, `Cookie` and `Host` are held back when a redirect leaves the origin. A
secret in any other header, such as `X-Api-Key`, goes to the new host too. Set `maxRedirects = 0` if the server you send
it to could redirect you elsewhere.
:::

## Reporting a vulnerability

Please report it privately, not in a public issue.
[SECURITY.md](https://github.com/cryo2010/nim-navi/blob/main/SECURITY.md) explains how.

## Further reading

- [Threat model](https://github.com/cryo2010/nim-navi/blob/main/THREAT_MODEL.md): what navi defends against and how that
  is verified
- [Hardening guide](https://github.com/cryo2010/nim-navi/blob/main/HARDENING.md): going beyond the defaults
