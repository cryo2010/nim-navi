---
description: "Certificate verification, private CAs, key pinning, TLS versions and ciphers."
---

# TLS

https works out of the box in a `-d:ssl` build. navi verifies the certificate chain and the host name of every
connection, against the system's trust store, and negotiates the newest TLS version both sides support.

The settings on this page live in `config.tls` and apply to the three native clients, over HTTP/3 too. On `navi/js`
the runtime owns TLS.

::: warning TLS settings are fixed when you create the client
A client builds its TLS contexts once and reuses them for every connection. Changing `api.config.tls` later does not
change what it trusts on HTTP/1.1 and HTTP/2: **certificates from the old CA keep verifying**. To rotate or withdraw
trust, close the client and create a new one.
:::

## Trusting a private CA

There are two ways, and the difference matters:

| | `caFile` | `caBundle` |
| --- | --- | --- |
| Value | Path of a PEM file | PEM text |
| Effect on the system's roots | **Replaces** them | **Adds** to them |
| Use it when | The client only talks to internal services | The client also talks to public ones |

```nim
var config = initNaviConfig()
config.tls.caFile = "/etc/ssl/internal-ca.pem"   # trust only this
let api = newNavi(config)
```

```nim
var config = initNaviConfig()
config.tls.caBundle = readFile("corp-root.pem")  # trust this as well
let api = newNavi(config)
```

`caFile` works like curl's `--cacert`: public https sites stop verifying until their roots are in the file too. With
both set, `caBundle` adds to the roots in `caFile`. As it is a string, it can also be embedded in the binary or
fetched at run time.

::: details SSL_CERT_FILE and SSL_CERT_DIR
These variables are ignored over HTTP/1.1 and HTTP/2, which use the system store at its fixed paths. HTTP/3 honors
them, as its default store is OpenSSL's own. With either one set, a client can therefore trust different roots per
protocol. Set `caFile` to make them all use the same ones.
:::

## Turning verification off

For tests against a self-signed server only:

```nim
config.tls.insecureSkipVerify = true
```

::: danger
This disables the chain and the host name check, so anyone on the network path can read and change the traffic. To
reach a server with a private certificate, use `caFile` or `caBundle`.
:::

## Pinning a public key

`pinnedKeys` accepts only servers whose public key is on the list, on top of the usual checks. A connection that does
not match is rejected before a request, or a [client certificate](/guide/client-certificates), goes out.

```nim
config.tls.pinnedKeys = @["r/pas0ue6zqoBH4vVvBxz7i+94EMJ3kAdyJWSd381TY="]
```

A pin is the base64 SHA-256 of the key (SPKI, the HPKP form). To compute one:

```sh
openssl x509 -in cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

::: tip
Pin a backup key as well, so that a routine key rotation does not lock you out.
:::

## Your own checks

`verifyCallback` gets the server's leaf certificate in DER form after the standard checks. Return `false` to reject
the connection. An error in it, a `Defect` such as an index out of bounds included, rejects it as well.

```nim
config.tls.verifyCallback = proc(leafDer: string): bool =
  isAllowed(leafDer)
```

A server that the callback rejects gets neither a request nor your client certificate.
Pins and the callback also run with `insecureSkipVerify` set, so you can replace the verification entirely.

## TLS versions

```nim
config.tls.minVersion = tls12
config.tls.maxVersion = tls13
```

The values are `tls10`, `tls11`, `tls12`, `tls13` and `tlsDefault`, which leaves that bound to the library. HTTP/3
always uses TLS 1.3, so navi does not use it when `maxVersion` is lower.

## Ciphers

OpenSSL has one list for TLS 1.3 and another one for older versions. Set whichever applies to the versions you allow:

```nim
config.tls.cipherSuites = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"               # TLS 1.3
config.tls.ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"       # up to TLS 1.2
```

An empty string, the default, keeps the library's selection.

## Session resumption

navi caches TLS sessions per client and resumes them on later connections to the same origin, which skips the
certificate exchange and the server's signature. That helps most when you open many short-lived connections. It is
on by default:

```nim
config.tls.resumeSessions = false   # turn it off
```

## See also

- [Client certificates](/guide/client-certificates) for mutual TLS
- [TLS failures](/guide/errors#tls-failures): what a refused certificate raises
- [All TLS fields](/reference/configuration#tls)
