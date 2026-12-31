## TLS records without data on the sync client; see flood_tls_spec.nim.
import unittest
import std/openssl
from std/net import SslContext, newContext, destroyContext, CVerifyNone
import navi
import navi/backend/openssl_ctx
import ./support_tls

const backendName = "sync"
template sync(x: untyped): untyped = x

include ./flood_tls_spec

suite "one call into OpenSSL":
  type Pair = tuple[client, server: SslPtr, toClient: BIO, clientCtx, serverCtx: SslContext]

  proc connected(): Pair =
    ## A client and a server that have completed a TLS 1.3 handshake in memory.
    let pki = testPki()
    result.clientCtx = newTlsContext(impatient().tls)
    result.serverCtx = newContext(verifyMode = CVerifyNone, certFile = pki.path("valid"),
                                  keyFile = pki.dir & "/leaf.key")
    let (client, rbio, wbio) = newClientSslMem(result.clientCtx, "localhost", true)
    result.client = client
    result.toClient = rbio
    result.server = SSL_new(result.serverCtx.context)
    let toServer = bioNew(bioSMem())
    let fromServer = bioNew(bioSMem())
    sslSetBio(result.server, toServer, fromServer)
    sslSetAcceptState(result.server)
    proc move(source, target: BIO) =
      var buf: array[4096, char]
      while (let n = bioRead(source, cast[cstring](addr buf[0]), buf.len.cint); n > 0):
        discard bioWrite(target, cast[cstring](addr buf[0]), n)
    for _ in 1 .. 4:
      discard sslDoHandshake(client)
      move(wbio, toServer)
      discard sslDoHandshake(result.server)
      move(fromServer, rbio)
    doAssert sslDoHandshake(client) == 1

  proc feed(p: Pair, data: string) =
    doAssert bioWrite(p.toClient, data.cstring, data.len.cint) == data.len

  proc free(p: Pair) =
    SSL_free(p.client)
    SSL_free(p.server)
    p.clientCtx.destroyContext()
    p.serverCtx.destroyContext()

  test "it should come back before it has taken any number of records":
    if not canFloodKeys(): skip()
    else:
      let p = connected()
      p.feed(p.server.keyUpdates(10 * readsPerTurn))       # each takes two reads
      var byte: char
      var calls = 0
      while true:
        let n = SSL_read(p.client, addr byte, 1)
        check n < 0 and SSL_get_error(p.client, n) == SSL_ERROR_WANT_READ
        if not takeCut(p.client, nil): break               # that was the empty BIO
        check not takeCut(p.client, nil)                   # it says so once
        inc calls
      check calls in 19 .. 21
      p.free()

  test "a connection with more to take in than that should not be quiet":
    if not canFloodKeys(): skip()
    else:
      let p = connected()
      check tlsQuiet(p.client, nil)
      p.feed(p.server.keyUpdates(10))
      check tlsQuiet(p.client, nil)
      p.feed(p.server.keyUpdates(10 * readsPerTurn))
      check not tlsQuiet(p.client, nil)
      p.free()
