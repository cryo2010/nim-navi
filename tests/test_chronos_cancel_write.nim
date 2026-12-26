## Cancelling on chronos: a request whose connection came from the pool, and a write
## that the peer has not taken yet.
import unittest
import std/[monotimes, strutils, times]
import navi/chronos
import navi/core/cancel
import navi/core/response          # navi's TimeoutError
import navi/backend/[chronos_write, unsent]
import ./support

suite "cancellation on chronos":
  test "timeouts.total should end an idempotent request on a pooled connection":
    # chronos cancels by raising in the request, where it was once taken for the pooled
    # connection having gone stale: the request was replayed on a new one with no limit.
    proc run(viaToken, streamed: bool): Future[tuple[ended: bool, ms: int]] {.async.} =
      var th: Thread[KeepAliveStallCtx]
      var port: int
      startKeepAliveStall(th, port, 3000)
      let url = "http://127.0.0.1:" & $port & "/"
      var cfg = initNaviConfig()
      cfg.timeouts = default(typeof(cfg.timeouts))
      let api = newNavi(cfg)
      discard await api.get(url)
      let token = newCancelToken()
      if viaToken: asyncSpawn (proc() {.async: (raises: []).} =
        try: await sleepAsync(chronos.milliseconds(300))
        except CancelledError: discard
        token.cancel())()
      else: api.config.timeouts.total = 300
      let start = getMonoTime()
      var ended = false
      let req = (proc() {.async.} =
        try:
          if streamed: discard await api.stream(GET, url, cancel = token)
          else: discard await api.get(url, cancel = token)
        except response.TimeoutError: ended = not viaToken
        except RequestCancelledError: ended = viaToken)()
      discard await withTimeout(req.join(), chronos.milliseconds(2800))
      result = (ended, int((getMonoTime() - start).inMilliseconds))
      await api.close()
      {.cast(gcsafe).}: joinThread(th)
    for viaToken in [false, true]:
      for streamed in [false, true]:
        checkpoint "token " & $viaToken & ", streamed " & $streamed
        let (ended, ms) = waitFor run(viaToken, streamed)
        check ended
        check ms < 2800

  test "a cancelled write should go out whole, and from memory that is still its own":
    # chronos keeps sending a write it had queued when the write's future is cancelled,
    # but frees the bytes: the peer then gets whatever the heap holds there next.
    proc run(stallMs: int): Future[tuple[got: string, queued: int]] {.async.} =
      const size = 6 shl 20
      let zs = repeat('Z', size - 4096)
      var got = newStringOfCap(size + 1)
      let done = newFuture[void]("test.done")
      proc serve(server: StreamServer, peer: StreamTransport) {.async: (raises: []).} =
        try:
          await sleepAsync(chronos.milliseconds(400))
          var buf = newString(1 shl 16)
          while true:
            let n = await peer.readOnce(addr buf[0], buf.len)
            if n == 0: break
            got.add buf[0 ..< n]
          await peer.closeWait()
        except CatchableError: discard
        done.complete()
      let server = createStreamServer(initTAddress("127.0.0.1:0"), serve, {ReuseAddr})
      server.start()
      let conn = await connect(server.localAddress())
      let waits = new(SendWaits)
      proc begin(): Future[void] =
        let data = new(string)
        data[] = repeat('x', size)
        conn.boundedWrite(data, stallMs, waits)
      let writing = begin()
      await sleepAsync(chronos.milliseconds(100))
      doAssert not writing.finished       # or this tests nothing
      await writing.cancelAndWait()
      doAssert writing.cancelled and waits.queued > 0
      var other: seq[string]
      for _ in 1 .. 20:
        other.add zs
        other[^1][0] = 'Y'               # a copy, in as many bytes as were freed
      let last = new(string)
      last[] = "!"
      await conn.boundedWrite(last, 0, waits)
      doAssert other.len == 20
      await conn.closeWait()
      await done
      server.stop()
      await server.closeWait()
      return (got, waits.queued)
    for stallMs in [0, 5000]:
      let (got, queued) = waitFor run(stallMs)
      check got.len == (6 shl 20) + 1
      check got.count('x') == 6 shl 20
      check got.endsWith("x!")
      check queued == 0
