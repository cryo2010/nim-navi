## Handles and clients that nobody closes, and a stream() whose time is up, on the sync
## client. The async twin is give_up_spec.nim.
import unittest
import std/[monotimes, os, times]
when defined(posix): from std/posix import fcntl, F_GETFD
import navi
import navi/core/cancel
import ./support_late

proc config(): NaviConfig =
  result = initNaviConfig()
  result.timeouts = default(typeof(result.timeouts))
  result.retry.limit = 0

template waitUntil(cond: untyped): bool =
  block:
    var ok = false
    for _ in 1 .. 1000:
      ok = cond
      if ok: break
      sleep(5)
    ok

type
  Kind = enum kStream, kWebSocket, kClient
  Loop = ref object
    me: Loop
    stream: StreamResponse
    socket: WebSocket

proc open(l: Loop, peer: LatePeer, kind: Kind) =
  let api = newNavi(config())
  case kind
  of kStream: l.stream = api.stream(GET, peer.url("/0/part"))
  of kWebSocket: l.socket = api.websocket(peer.url("/0/ws", "ws"))
  of kClient:
    # A middleware that refers to its client puts it in a cycle.
    if l.me != nil:
      api.config.middleware.add NaviMiddleware(proc(ctx: NaviContext) =
        doAssert api != nil
        ctx.next())
    discard api.get(peer.url("/0/ok"))           # leaves a pooled connection

suite "handles that nobody closes, sync":
  test "drain on a token that was tripped already should hang up":
    let peer = startLate()
    let api = newNavi(config())
    let token = newCancelToken()
    let stream = api.stream(GET, peer.url("/0/part"), cancel = token)
    check waitUntil peer.connected
    token.cancel()
    expect RequestCancelledError: stream.drain(proc(data: string) = discard)
    check waitUntil(not peer.connected)
    api.close()
    peer.stop()

  test "timeouts.total should bound stream() with its redirects":
    let peer = startLate()
    var cfg = config()
    cfg.timeouts.total = 1000
    let api = newNavi(cfg)
    let start = getMonoTime()
    expect navi.TimeoutError: discard api.stream(GET, peer.url("/700/again"))
    check (getMonoTime() - start).inMilliseconds in 900 .. 1300
    api.close()
    peer.stop()

  when defined(posix):
    test "a stream whose connection fails before the headers should leave no descriptor":
      proc openFds(): int =
        for fd in 0 ..< 1024:
          if fcntl(fd.cint, F_GETFD) != -1: inc result
      let peer = startLate()
      let api = newNavi(config())
      proc fails(n: int) =
        for _ in 1 .. n:
          expect IOError: discard api.stream(GET, peer.url("/0/hangup"))
          check waitUntil(not peer.connected)
      fails(2)
      let before = openFds()
      fails(20)
      check openFds() <= before + 1              # (the peer's own come and go)
      api.close()
      peer.stop()

    test "an upload the server did not want should keep nothing of its handle alive":
      proc openFds(): int =
        for fd in 0 ..< 1024:
          if fcntl(fd.cint, F_GETFD) != -1: inc result
      let peer = startLate()
      proc openAndDrop() =
        let api = newNavi(config())
        api.config.expectContinueMs = 3_000
        var held: StreamResponse               # the producer refers to its own handle
        proc body(): string =
          doAssert held.isNil
          "x"
        held = api.stream(POST, peer.url("/0/part"), body = body)
        doAssert held.status == 200
      openAndDrop()
      let before = openFds()
      for _ in 1 .. 5:
        openAndDrop()
        check waitUntil(not peer.connected)    # with no cycle to collect first
      check openFds() <= before + 1
      peer.stop()

  test "one that is dropped should hang up":
    let peer = startLate()
    proc lose(kind: Kind) = Loop().open(peer, kind)
    for kind in Kind:
      checkpoint $kind
      lose(kind)
      check waitUntil(not peer.connected)
    peer.stop()

  when defined(gcOrc):
    test "one that the cycle collector finds should hang up":
      let peer = startLate()
      proc lose(kind: Kind) =
        let l = Loop()
        l.me = l
        l.open(peer, kind)
      for kind in Kind:
        checkpoint $kind
        lose(kind)
        GC_fullCollect()
        check waitUntil(not peer.connected)
      peer.stop()
