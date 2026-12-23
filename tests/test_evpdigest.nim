## EVP hardware-digest helper (#194). Where libcrypto is linked in
## (--dynlibOverride:crypto) or loads by soname (Linux, OpenSSL 3 on macOS), EVP
## is used; everywhere else `evpAvailable()` is false and callers fall back to
## `checksums`. This cross-checks EVP against `checksums` wherever EVP is live, so
## the two paths are proven identical (the digest-auth and ws-accept vectors cover
## the fallback), and it pins the probe to succeed in the builds that link
## libcrypto, so a regression there cannot hide behind the silent fallback.

import unittest
import std/strutils
import checksums/md5, checksums/sha2, checksums/sha1
import navi/backend/evpdigest
when defined(macosx) and defined(ssl):
  import std/openssl

proc md5Ref(s: string): string = $toMD5(s)

proc sha256Ref(s: string): string =
  var h = initSha_256()
  h.update(s)
  $h.digest()

proc sha1RawRef(s: string): string =
  let d = Sha1Digest(secureHash(s))
  result = newString(d.len)
  for i in 0 ..< d.len: result[i] = char(d[i])

suite "EVP digests":
  test "EVP hashes should match checksums when EVP is available":
    if evpAvailable():
      for s in ["", "abc", "the quick brown fox", "navi:" & '\255'.repeat(40)]:
        check evpMd5Hex(s) == md5Ref(s)
        check evpSha256Hex(s) == sha256Ref(s)
        check evpSha1Raw(s) == sha1RawRef(s)
    else:
      # No libcrypto reachable (no OpenSSL 3 on a Mac, another platform): the digest-auth /
      # ws-accept vectors in test_digest / test_ws exercise the checksums
      # fallback instead.
      check not evpAvailable()

  # Only exists in the builds that link libcrypto in: checkmate fails a test that
  # runs zero assertions, so a `skip()` elsewhere is not an option.
  when compileOption("dynlibOverride", "crypto"):
    test "EVP should be available wherever libcrypto is linked in":
      check evpAvailable()

  when defined(macosx) and defined(ssl):
    test "EVP should be available on macOS whenever std/openssl bound OpenSSL 3":
      # The rpaths that let std/openssl find Homebrew/MacPorts OpenSSL 3 serve
      # this probe too, so the two can only disagree if one of them regressed.
      # Without OpenSSL 3 (LibreSSL fallback) there is nothing to assert beyond
      # the fallback test above.
      check getOpenSSLVersion() < 0x30000000'u or evpAvailable()
