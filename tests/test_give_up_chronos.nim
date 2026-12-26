## Slow peers and abandoned requests, on chronos; see give_up_spec.nim.
import unittest
import std/[monotimes, net, options, os, strutils]
from std/times import inMilliseconds
import navi/chronos
import navi/backend/api             # ProxyTarget
import navi/backend/chronos as be
import navi/core/[cancel, request]
import navi/core/response as naviresp
import ./support_gate, ./support_late, ./support_port, ./support_reader

const backendName = "chronos"
proc pause(ms: int) = waitFor sleepAsync(ms.milliseconds)
proc within[T](fut: Future[T], ms: int): bool =
  discard waitFor race(FutureBase(fut), FutureBase(sleepAsync(ms.milliseconds)))
  fut.finished

include ./give_up_spec

suite "giving up a future, chronos":
  test "cancelling a request that has a timeout should end the request":
    # `race`, which bounds it, does not cancel what it waits for.
    let peer = startReader(rkDeaf)
    let api = newNavi(config(total = 60_000))
    let sending = api.post(peer.url, body = repeat('x', big))
    pause(100)
    check not sending.finished
    waitFor sending.cancelAndWait()
    peer.release()
    check waitUntil peer.over
    check peer.received < big
    waitFor api.close()
    peer.stop()
