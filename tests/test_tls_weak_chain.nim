## Which certificate signatures and keys navi refuses by itself on a TLS library that
## has no security levels (LibreSSL, see `installChainCheck`). The decision is pure
## logic over the DER, so it is tested for algorithms no local CA has to produce;
## tls_conformance.sh runs the whole check against the real library on macOS.
import unittest
import std/strutils
import navi/backend/openssl_ctx

proc der(tag: char, body: string): string =
  result.add tag
  if body.len < 0x80: result.add char(body.len)
  elif body.len < 0x100: result.add "\x81" & char(body.len)
  else: result.add "\x82" & char(body.len shr 8) & char(body.len and 0xff)
  result.add body

proc cert(oid: string, params = "\x05\x00", tbsLen = 700): string =
  ## The outer shape of a certificate signed with the algorithm `oid` (hex).
  der('\x30', der('\x30', repeat('\x00', tbsLen)) &
              der('\x30', der('\x06', parseHexStr(oid)) & params) &
              der('\x03', repeat('\x00', 257)))

proc pss(hash: string): string =
  der('\x30', der('\xa0', der('\x30', der('\x06', parseHexStr(hash)) & "\x05\x00")))

const
  rsa = "2a864886f70d0101"
  ecdsa = "2a8648ce3d04"
  nistSig = "608648016503040"
  sha256 = "608648016503040201"
  sha1 = "2b0e03021a"

suite "weak certificate signatures":
  test "SHA-2 and SHA-3 signatures and EdDSA are strong":
    for oid in [rsa & "0b", rsa & "0c", rsa & "0d", rsa & "0e",
                ecdsa & "0301", ecdsa & "0302", ecdsa & "0303", ecdsa & "0304",
                nistSig & "302", nistSig & "30a", nistSig & "30e"]:
      check strongSignature(cert(oid))
    check strongSignature(cert("2b6570", params = ""))     # Ed25519
    check strongSignature(cert("2b6571", params = ""))     # Ed448
    check strongSignature(cert(rsa & "0b", tbsLen = 20))

  test "MD2, MD4, MD5 and SHA-1 signatures are refused":
    for oid in [rsa & "02", rsa & "03", rsa & "04", rsa & "05", ecdsa & "01",
                "2a8648ce380403", "2b0e03021d"]:        # dsa-with-SHA1, sha1WithRSA (OIW)
      check not strongSignature(cert(oid))

  test "an RSA-PSS signature is as strong as the digest in its parameters":
    check strongSignature(cert(rsa & "0a", pss(sha256)))
    check not strongSignature(cert(rsa & "0a", pss(sha1)))
    check not strongSignature(cert(rsa & "0a", der('\x30', "")))   # the default: SHA-1
    check not strongSignature(cert(rsa & "0a", ""))

  test "an algorithm navi does not know is refused":
    for oid in ["2a0304", rsa, rsa & "0b00", ecdsa & "03", nistSig & "2"]:
      check not strongSignature(cert(oid & (if oid.len mod 2 == 0: "" else: "0")))

  test "a truncated or damaged certificate is refused, not read past its end":
    let good = cert(rsa & "0b", tbsLen = 40)
    for n in 0 ..< 60: check not strongSignature(good[0 ..< n])
    for i in 0 ..< 60:
      for flip in [0x01, 0x7f, 0x80, 0xff]:
        var bad = good
        bad[i] = char(ord(bad[i]) xor flip)
        discard strongSignature(bad)
    check not strongSignature("")
    check not strongSignature("\x30\x84\xff\xff\xff\xff")

suite "weak certificate keys":
  test "RSA and DSA need 2048 bits, elliptic curves 224":
    for kind in [6, 912, 116]:
      check strongKey(kind, 2048)
      check not strongKey(kind, 2047)
      check not strongKey(kind, 1024)
    check strongKey(408, 256)
    check not strongKey(408, 192)
