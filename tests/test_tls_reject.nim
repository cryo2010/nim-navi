## Certificate rejection on the sync backend, and the checks every backend shares:
## `verifyPeer` on its own, and the rule for which failed address to report.
##
## `verifyPeer` repeats after the handshake what the handshake already enforced, so a
## request can never show whether it works: the first layer hides it. The layer tests
## take that layer away and require this one to refuse the certificate by itself.
import unittest
import std/[nativesockets, net, openssl, os, strutils]
import navi/backend/sync as be
import navi/backend/api
import navi/backend/[happyeyeballs, resolver]
import navi/backend/openssl_ctx
import navi/core/response as naviresp
import ./support_tls

const backendName = "sync"
type HandshakeFailure = ValueError

proc dial(host: string, port: int, cfg: TlsConfig, connectMs: int,
          proxy = ProxyTarget()) =
  be.connect(host, port, not proxy.isSet, cfg, proxy, connectMs = connectMs).close()

include ./reject_tls_spec

proc verdict(ctx: SslContext, cert, host: string): string =
  ## Complete a handshake that checks no identity against a peer presenting `cert`,
  ## then return what `verifyPeer` alone says about it ("" when it accepts).
  let peer = startPeer(pkTls, cert)
  let sock = newSocket()
  sock.connect("127.0.0.1", Port(peer.port))
  let ssl = newClientSsl(ctx, sock.getFd, host, verify = false)
  try:
    doAssert SSL_connect(ssl) == 1, "the handshake itself should have been accepted"
    verifyPeer(ssl, host, verify = true)
  except ValueError as e:
    result = e.msg
    doAssert e.isCertRejection
  finally:
    SSL_free(ssl)
    sock.close()
  peer.stop()

suite "verifyPeer on its own":
  teardown: stopLeftovers()

  test "it should refuse a name the handshake was not told to check":
    let ctx = newTlsContext(trusting())       # the chain is verified, no name is bound
    check verdict(ctx, "valid", "127.0.0.1") == ""
    check verdict(ctx, "valid", "localhost") == ""
    check verdict(ctx, "wrongname", "127.0.0.1") ==
      "navi: certificate does not match IP 127.0.0.1"
    check verdict(ctx, "wrongname", "localhost") ==
      "navi: certificate does not match host localhost"
    ctx.destroyContext()

  test "it should refuse a chain the handshake let through":
    # Verification off in the context, so OpenSSL records the problem and carries on.
    # The CA goes in through caBundle: std/net ignores caFile when it does not verify.
    let ctx = newTlsContext(TlsConfig(insecureSkipVerify: true,
                                      caBundle: readFile(testPki().path("ca"))))
    check verdict(ctx, "valid", "127.0.0.1") == ""
    for (cert, code) in {"expired": 10, "notyet": 9, "untrusted": 20,
                         "selfsigned": 18}:
      checkpoint cert
      let msg = verdict(ctx, cert, "127.0.0.1")
      check msg.startsWith("navi: certificate verification failed for 127.0.0.1" &
                           ": certificate verification failed: ")
      check msg.endsWith("(" & $code & ")")
    check verdict(ctx, "wrongname", "127.0.0.1") ==
      "navi: certificate does not match IP 127.0.0.1"
    ctx.destroyContext()

  test "it should refuse a TLS 1.3 session cached with verification off":
    proc SSL_session_reused(ssl: SslPtr): cint {.cdecl, dynlib: DLLSSLName, importc.}
    let ca = readFile(testPki().path("ca"))
    for cert in ["valid", "expired", "wrongname"]:
      checkpoint cert
      let cache = newTlsSessionCache()
      let peer = startPeer(pkTls, cert)
      let slot = cache.newSlot("127.0.0.1:" & $peer.port)
      for verify in [false, true]:
        let ctx = newTlsContext(TlsConfig(insecureSkipVerify: not verify, caBundle: ca,
                                          minVersion: tls13))
        ctx.enableResumption(cache)
        let sock = newSocket()
        sock.connect("127.0.0.1", Port(peer.port))
        let ssl = newClientSsl(ctx, sock.getFd, "127.0.0.1", verify, slot)
        check SSL_connect(ssl) == 1
        check SSL_session_reused(ssl) == cint(ord(verify))
        if not verify:
          var byte: char
          check SSL_read(ssl, addr byte, 1) == 1     # takes the ticket in as well
          check cache.sessionCount == 1
        elif cert == "valid":
          verifyPeer(ssl, "127.0.0.1", true, slot)
        else:
          expect ValueError: verifyPeer(ssl, "127.0.0.1", true, slot)
          check cache.sessionCount == 0
        discard SSL_shutdown(ssl)       # or SSL_free would spoil the cached session
        SSL_free(ssl)
        sock.close()
        ctx.destroyContext()
      peer.stop()
      cache.close()

suite "recognising a refused certificate in the error queue":
  test "both packings of an OpenSSL error should be understood":
    check isSslFailure(0x0A000086.culong, 0x30000000'u, SSL_R_CERTIFICATE_VERIFY_FAILED)       # OpenSSL 3.0
    check isSslFailure(0x0A000086.culong, 0x40000000'u, SSL_R_CERTIFICATE_VERIFY_FAILED)       # OpenSSL 4
    check isSslFailure(0x1416F086.culong, 0x1010107f'u, SSL_R_CERTIFICATE_VERIFY_FAILED)       # OpenSSL 1.1.1
    check isSslFailure(0x14007086.culong, 0x20000000'u, SSL_R_CERTIFICATE_VERIFY_FAILED)       # LibreSSL

  test "other errors should not be taken for one":
    check not isSslFailure(0x0A000126.culong, 0x30000000'u, SSL_R_CERTIFICATE_VERIFY_FAILED)   # unexpected eof
    check not isSslFailure(0x05800086.culong, 0x30000000'u, SSL_R_CERTIFICATE_VERIFY_FAILED)   # not libssl's 134
    check not isSslFailure(0x80000086.culong, 0x30000000'u, SSL_R_CERTIFICATE_VERIFY_FAILED)   # errno 134
    check not isSslFailure(0x0B06F086.culong, 0x1010107f'u, SSL_R_CERTIFICATE_VERIFY_FAILED)
    check isSslFailure(0x0A000126.culong, 0x30000000'u, SSL_R_UNEXPECTED_EOF_WHILE_READING)
    check not isSslFailure(0.culong, 0x30000000'u, SSL_R_CERTIFICATE_VERIFY_FAILED)

suite "peers of a test that raised":
  test "they should be ended with their memory still intact":
    # Dropping the only reference right after the start is what a raising test does.
    for kind in [pkTls, pkStall, pkDrop]:
      for _ in 1 .. 8:
        proc abandon() = discard startPeer(kind, "valid")
        abandon()
    GC_fullCollect()
    check leftovers() == 24
    stopLeftovers()                          # fails the test if a peer had trouble
    check leftovers() == 0

suite "which failed address to report":
  proc rejected(msg: string): ref CatchableError =
    result = newException(ValueError, msg)
    result.markCertRejection()

  test "a rejection should only give way to another rejection":
    var kept: ref CatchableError
    kept.keepFailure(newException(IOError, "reset"))
    check kept.msg == "reset"
    kept.keepFailure(newException(IOError, "reset again"))
    check kept.msg == "reset again"
    kept.keepFailure(rejected("expired"))
    check kept.msg == "expired"
    kept.keepFailure(newException(IOError, "reset"))
    check kept.msg == "expired"
    kept.keepFailure(rejected("untrusted"))
    check kept.msg == "untrusted"

  test "marking should keep the cause an error already had":
    # A verify callback can raise an error of its own, or the same one every time.
    let cause = newException(IOError, "pin store unreachable")
    let e = newException(ValueError, "refused by policy", cause)
    check not e.isCertRejection
    e.markCertRejection()
    e.markCertRejection()
    check e.isCertRejection
    check e.parent.parent == cause
    check not isCertRejection(nil)
