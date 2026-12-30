---
description: "HTTP, HTTPS and SOCKS5 proxies, proxy credentials and NO_PROXY."
---

# Proxies

Set `config.proxy`:

```nim
var config = initNaviConfig()
config.proxy = "http://proxy.internal:8080"
let api = newNavi(config)
```

If you do not, navi uses the `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` environment variables.

| Scheme | Default port | What happens |
| --- | --- | --- |
| `http://`, or just `host:port` | 80 | A `CONNECT` tunnel for https and WebSocket targets. A plain http target is requested from the proxy. |
| `https://` | 443 | The same, inside TLS to the proxy |
| `socks5://`, `socks5h://`, `socks://` | 1080 | A SOCKS5 tunnel for every target. The proxy resolves the name. |

An unknown scheme or a URL without a host raises a `ValueError` in `newNavi`.

You can also change `api.config.proxy` later. The next request then uses the new proxy, on a connection of its own, or
raises the `ValueError` if the URL is invalid. navi reads the environment variables when you create the client and
again when `proxy` changes.

::: info
Proxies work on the three native clients. `navi/js` refuses `config.proxy`, because `fetch` cannot be told which proxy
to use. Configure the runtime instead. With a proxy, navi does not use HTTP/3, since QUIC would go around it.
:::

## Credentials

Put them in the URL, with special characters percent-encoded (`p%40ss`):

```nim
config.proxy = "https://user:pass@proxy.internal"
config.proxy = "socks5://user:pass@127.0.0.1:1080"
```

navi sends them to the proxy only. A `Proxy-Authorization` header that you set yourself goes out with an http target
through an HTTP proxy, and is dropped everywhere else.

## TLS to the proxy

With an `https://` proxy, navi verifies the proxy's certificate against the proxy's host name before it sends anything.
The TLS connection to the target runs end to end inside the tunnel.

| `config.tls` | Applies to the proxy |
| --- | --- |
| `caFile`, `caBundle`, versions, ciphers, session resumption | Yes |
| `pinnedKeys`, `verifyCallback`, client certificate, `insecureSkipVerify` | No, only to the target |

The proxy's certificate is therefore always verified. If it comes from a private CA, set `caFile` or `caBundle`.

## Reaching targets directly

`NO_PROXY` (or `no_proxy`) lists targets that bypass the proxy, separated by commas or blanks. It applies to
`config.proxy` as well.

| Entry | Excludes |
| --- | --- |
| `example.com`, `.example.com` | The name and its subdomains |
| `10.0.0.1`, `::1`, `[::1]` | The address, however the URL writes it |
| `10.0.0.0/8`, `fd00::/8` | Every address in the block |
| `example.com:8443`, `10.0.0.1:81`, `[::1]:81` | The same, on that port only |
| `*` | Everything |

navi does not look names up for this, so an address entry never matches a URL with a name in it. An entry that it cannot
parse excludes nothing.
