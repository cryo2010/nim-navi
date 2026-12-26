## What a proc has built when it raises has to be freed. Nim (2.2, orc and arc) does not do
## that for a string in `result`: every read that timed out on the sync client lost its
## 64 KiB buffer, and every truncated gzip body all that had been decoded of it. Such a proc
## builds a local instead.
import unittest
import std/[net, strutils]
import navi/backend/sync
import navi/backend/api
import navi/core/[decompress, headers, request, response, url]
import navi/proto/ws
import navi/proto/h2/huffman
import ./support_tls

const
  rounds = 40
  gzip = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff"     # header; a stored block follows

template growth(body: untyped): int =
  ## Bytes of Nim heap that `rounds` runs of `body`, each of which has to raise, keep.
  block:
    template attempt() =
      var raised = false
      try: body
      except CatchableError: raised = true
      doAssert raised, "nothing raised"
    for _ in 1 .. 3: attempt()           # what is allocated once and kept
    GC_fullCollect()
    let before = getOccupiedMem()
    for _ in 1 .. rounds: attempt()
    GC_fullCollect()
    getOccupiedMem() - before

proc dial(peer: TlsPeer, tls: bool): Conn =
  var cfg = defaultTls()
  cfg.caFile = testPki().path("ca")
  connect("127.0.0.1", peer.port, tls, cfg, ProxyTarget(), readMs = 2)

proc timeouts(conn: Conn): int =
  growth: discard conn.recvSome()

proc truncated(size: int): Response =
  ## A gzip body holding `size` bytes in a stored block, cut off before its trailer.
  const stored = 60_000
  var body = gzip
  for _ in 1 .. size div stored:
    body.add "\x00"
    body.add char(stored and 0xff)
    body.add char(stored shr 8)
    body.add char(not(stored) and 0xff)
    body.add char((not(stored) shr 8) and 0xff)
    body.add repeat('x', stored)
  initResponse(200, "", "HTTP/1.1", initHeaders({"content-encoding": "gzip"}), body)

suite "memory after an error":
  teardown: stopLeftovers()

  test "a read that times out should free its buffer":
    let plain = startPeer(pkStall)
    let conn = plain.dial(tls = false)
    check timeouts(conn) < naviReadBufSize
    conn.close()
    plain.stop()

  test "a TLS read that times out should free its buffer":
    let peer = startPeer(pkTls, "valid")
    let conn = peer.dial(tls = true)
    var got = ""
    while got.len == 0:
      try: got = conn.recvSome()
      except response.TimeoutError: discard    # 2 ms can be too short for the peer's first byte
    check got == "."                  # it says nothing more
    check timeouts(conn) < naviReadBufSize
    conn.close()
    peer.stop()

  test "a truncated compressed body should be freed":
    let resp = truncated(120_000)
    let grown = growth:
      var copy = resp
      decodeBody(copy, NaviConfigBase(decompress: true))
    check grown < 120_000

  test "an invalid Huffman string should be freed":
    let bad = repeat('\x1f', 50_000) & "\xff\xff\xff\xff"
    let grown = growth: discard huffmanDecode(bad)
    check grown < 50_000

  test "a refused WebSocket header should free the request head":
    let url = parseUrl("http://127.0.0.1/" & repeat('p', 50_000))
    let extra = initHeaders({"x": "a\r\nb"})
    let grown = growth: discard upgradeRequest(url, "key", extra)
    check grown < 50_000
