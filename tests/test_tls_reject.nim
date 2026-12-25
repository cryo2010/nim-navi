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
import navi/backend/happyeyeballs
import navi/backend/openssl_ctx
import navi/core/response as naviresp
import ./support_tls

const backendName = "sync"
type HandshakeFailure = ValueError

proc dial(host: string, port: int, cfg: TlsConfig, connectMs: int) =
  be.connect(host, port, true, cfg, ProxyTarget(), connectMs = connectMs).close()

include ./reject_tls_spec

proc verdict(ctx: SslContext, cert, host: string): string =
  ## Complete a handshake that checks no identity against a peer presenting `cert`,
  ## then return what `verifyPeer` alone says about it ("" when it accepts).
  let peer = startPeer(pkTls, cert)
  let sock = newSocket()
  sock.connect("127.0.0.1", Port(peer.port))
  let ssl = newClientSsl(ctx, sock.getFd, host, verify = false)
  doAssert SSL_connect(ssl) == 1, "the handshake itself should have been accepted"
  try: verifyPeer(ssl, host, verify = true)
  except ValueError as e:
    result = e.msg
    doAssert e.isCertRejection
  SSL_free(ssl)
  sock.close()
  peer.stop()

suite "verifyPeer on its own":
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
