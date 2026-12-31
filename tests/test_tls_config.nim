## What a `TlsConfig` is refused for before anything is dialled. All native clients build
## their contexts from it in one place.
import unittest
import std/[net, os, strutils]
import navi/backend/[api, openssl_ctx]
import ./support_tls

proc problem(cfg: TlsConfig): string =
  ## Why no context can be made of `cfg`; "" if one can.
  try: newTlsContext(cfg).destroyContext()
  except CatchableError as e:
    check e of ValueError
    result = e.msg

proc refuses(cfg: TlsConfig, needle: string): bool =
  let why = cfg.problem
  result = needle in why
  if not result: echo "  got '", why, "'"

suite "a damaged certificate in a TlsConfig (#638)":
  setup:
    let pki = testPki()
    let good = readFile(pki.path("ca"))
    let other = readFile(pki.path("rogue"))
    let garbled = "-----BEGIN CERTIFICATE-----\nMIIBgarbage\n-----END CERTIFICATE-----\n"
    let cut = other[0 ..< other.len div 2]
    let noEnd = other[0 ..< other.find("-----END")]
    let noBegin = other[other.find('\n') + 1 .. ^1]
    let badHeader = other.replace("-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE")
    let damaged = @[garbled, cut, noEnd, noBegin, badHeader,
                    other.replace("-----BEGIN CERTIFICATE-----", "-----BEGIN")]

  test "it should be refused in caBundle, wherever it is":
    check TlsConfig(caBundle: good).problem == ""
    check TlsConfig(caBundle: "a comment\n" & good & "\r\nanother\n" &
                    other.replace("\n", "\r\n") & "\n# the end").problem == ""
    for bad in damaged:
      checkpoint bad[0 ..< min(40, bad.len)]
      check TlsConfig(caBundle: good & bad).refuses("in TlsConfig.caBundle")
      check TlsConfig(caBundle: good & bad & good).refuses("in TlsConfig.caBundle")
      check TlsConfig(caBundle: bad & good).refuses("in TlsConfig.caBundle")
    check TlsConfig(caBundle: "nothing").refuses("no certificate found in TlsConfig.caBundle")

  test "it should be refused in the client's chain":
    let leaf = readFile(pki.path("valid"))
    let key = readFile(pki.dir / "leaf.key")
    let file = pki.dir / "chain.pem"
    check TlsConfig(certPem: leaf & good, keyPem: key).problem == ""
    check TlsConfig(certPem: leaf & key & good).problem == ""
    for bad in damaged:
      checkpoint bad[0 ..< min(40, bad.len)]
      check TlsConfig(certPem: leaf & bad, keyPem: key).refuses("in TlsConfig.certPem")
      writeFile(file, leaf & good & bad)
      check TlsConfig(certFile: file, keyFile: pki.dir / "leaf.key").refuses("in " & file)

  test "the end of the certificates should be told from a damaged one on every library":
    check isPemEnd(0x0480006C.culong, 0x30000000'u)          # OpenSSL 3
    check isPemEnd(0x0906D06C.culong, 0x1010107f'u)          # OpenSSL 1.1.1
    check isPemEnd(0x0906D06C.culong, 0x20000000'u)          # LibreSSL
    check not isPemEnd(0x04800064.culong, 0x30000000'u)      # bad base64 decode
    check not isPemEnd(0x0906D064.culong, 0x1010107f'u)
    check not isPemEnd(0x0A00006C.culong, 0x30000000'u)      # another library's 108
    check not isPemEnd(0x8000006C.culong, 0x30000000'u)      # errno 108
    check not isPemEnd(0.culong, 0x30000000'u)

suite "a NUL in a TlsConfig (#639)":
  test "it should be refused, and the value not told":
    let pki = testPki()
    let ca = pki.path("ca")
    let leaf = pki.path("valid")
    let key = pki.dir / "leaf.key"
    template refused(field, value: untyped) =
      block:
        var cfg = TlsConfig(caFile: ca, certFile: leaf, keyFile: key)
        cfg.field = value & "\0x"
        let why = cfg.problem
        checkpoint why
        check "NUL in TlsConfig." & astToStr(field) in why
        check value notin why
    refused(caFile, ca)
    refused(certFile, leaf)
    refused(keyFile, key)
    refused(pkcs12File, "bundle.p12")
    refused(password, "secret")
    refused(ciphers, "ECDHE-RSA-AES128-GCM-SHA256")
    refused(cipherSuites, "TLS_AES_128_GCM_SHA256")
