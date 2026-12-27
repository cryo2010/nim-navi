---
description: "Present a client certificate for mutual TLS, and clear its key from memory."
---

# Client certificates

For mutual TLS (mTLS), navi can present a client certificate from a file or from memory. This works on the three
native clients.

::: code-group

```nim [PEM files]
config.tls.certFile = "client.pem"
config.tls.keyFile = "client.key"     # leave it out if client.pem holds both
```

```nim [Encrypted key]
config.tls.certFile = "client.pem"
config.tls.keyFile = "client.enc.key"
config.tls.password = readFile("/run/secrets/key-password")
```

```nim [PKCS#12]
config.tls.pkcs12File = "client.p12"
config.tls.password = readFile("/run/secrets/p12-password")
```

```nim [In memory]
config.tls.certPem = certificate      # such as from a secrets manager
config.tls.keyPem = key
```

:::

Configure one source. If there are several, `pkcs12File` wins, then `certPem` and `keyPem`, then `certFile` and
`keyFile`.

## Formats

- **PEM and DER** both work for files and are told apart by their content, not the file extension.
- **Encrypted keys** may be PEM or PKCS#8 DER. Without a `password` the load fails at once, rather than asking for one
  on the terminal.
- **RSA, ECDSA and Ed25519** keys work as long as OpenSSL supports them.
- **Intermediates** in PEM text or a PKCS#12 bundle are sent along, so a server that trusts only the root can validate
  the chain.
- A key without a certificate is rejected.

::: details How PEM is detected
A file is read as PEM when a `-----BEGIN` boundary starts one of its lines, and as DER otherwise. Explanatory text
before the boundary is allowed (RFC 7468). To make an encrypted PKCS#8 DER key:

```sh
openssl pkcs8 -topk8 -outform DER -v2 aes-256-cbc -in client.key -out client.der.key
```
:::

## Clearing the key from memory

`certPem`, `keyPem` and `password` are ordinary strings, and a client keeps its copy for as long as it lives. In a
long-running process, a core file or a heap dump then shows the key in cleartext. `clearTlsSecrets` closes that window
once the client exists:

```nim
let api = newNavi(config)
api.clearTlsSecrets()          # navi's copy
config.tls.clearTlsSecrets()   # and yours, since newNavi copied the config
```

navi builds all TLS contexts first and then zeroes the strings, so the client keeps working, client certificate
included. For any other secret string you hold, use `cleanse(secret)`.

::: warning Read secrets at run time
A string from a literal, a `const` or `staticRead` is part of the binary, and no wipe can reach it. Load keys and
passwords from a file, an environment variable or a secrets API.
:::

A few things to know:

- **HTTP/3**: in a `-d:naviHttp3` build it raises a `ValueError` while `config.http` has `H3`, because every new
  HTTP/3 connection needs the key. Leave `H3` out if you want the wipe. A closed client can always be wiped.
- **Errors**: as it builds the TLS contexts, it can raise what the first connect would have: a `ValueError` for a bad
  credential or an `IOError` for an unreadable file. The strings are left as they were in that case.
- **Derived clients**: [`extend`](/reference/configuration#deriving-a-client) copies the config. Derive a client
  *before* you clear its parent, and clear the derived one too.
- **Files**: `certFile`, `keyFile` and `pkcs12File` are paths, so they stay. navi zeroes what it read from them once it
  is loaded.
- **`navi/js`** has the same two calls so that shared code compiles. They only drop the strings.
