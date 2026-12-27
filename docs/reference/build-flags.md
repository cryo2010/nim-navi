---
description: "Compile-time flags and environment variables that change a navi build."
---

# Build flags

Pass these to `nim c`, or put them in your project's `nim.cfg`.

| Flag | Default | Effect |
| --- | --- | --- |
| `-d:ssl` | off | https and wss on the native clients. You almost always want this. |
| `-d:naviHttp3` | off | [HTTP/3](/guide/http2-and-http3#http-3). Needs [ngtcp2, nghttp3, OpenSSL >= 3.5 and a C++ compiler](/guide/installation#http-3). |
| `-d:sslVersion=3-x64` | unset | Load the OpenSSL 3 DLLs on [Windows](/guide/installation#windows). |
| `-d:naviNoOpenSSLRpath` | off | Do not record the Homebrew and MacPorts OpenSSL directories in a [macOS](/guide/installation#macos) binary. |
| `-d:naviFairSliceUs=<microseconds>` | `2000` | How long connection I/O may run before the [event loop](/guide/downloads#fairness-on-the-event-loop) gets a turn. |

A typical `nim.cfg`:

```ini
-d:ssl
@if windows:
  -d:sslVersion=3-x64
@end
```

## Environment variables

These are read at **build** time:

| Variable | Effect |
| --- | --- |
| `NAVI_OPENSSL_DIR` | A directory with `libssl.3.dylib` to prefer on macOS. |
| `PKG_CONFIG_PATH` | Where `pkg-config` finds ngtcp2, nghttp3 and OpenSSL for a `-d:naviHttp3` build. |

These are read at **run** time, when a client is created: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`. See
[Proxies](/guide/proxies).
