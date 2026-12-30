## Closing a client during a connect, on asyncdispatch; see close_connect_spec.nim.
import unittest
import std/[asyncdispatch, options, os, strutils]
from std/nativesockets import Domain
import navi/asyncdispatch
import navi/backend/asyncdispatch as be
import navi/backend/[openssl_ctx, resolve_async, resolver, tls_store]
import navi/core/cancel
import navi/core/response as naviresp
import ./support_tls, ./support_gate

const backendName = "asyncdispatch"
proc pause(ms: int) = waitFor sleepAsync(ms)
proc within[T](fut: Future[T], ms: int): bool = waitFor be.withinMs(fut, ms)

include ./close_connect_spec

suite "a connect that is given up, asyncdispatch":
  teardown: stopLeftovers()

  test "its completion should not reach the event loop, or another socket":
    # The connects are all done before the loop hears of the first. It hears of one a turn
    # on Windows, so the others are given up, and their sockets closed, by the time it is
    # their turn. std then raised out of `poll`.
    let peer = startPeer(pkStall)
    let gaveUp = newFuture[void]("test.gaveUp")
    var racing: seq[Future[tuple[fd: AsyncFD, idx: int]]]
    for _ in 1 .. 8: racing.add happyConnect(@["127.0.0.1"], peer.port, gaveUp)
    os.sleep(200)
    gaveUp.complete()
    var open: seq[AsyncFD]
    for fut in racing:
      if within(fut, promptMs) and not fut.failed: open.add fut.read.fd
      check fut.finished
    # These get the numbers of the closed sockets.
    for _ in racing:
      let fut = happyConnect(@["127.0.0.1"], peer.port)
      check within(fut, promptMs)
      open.add fut.read.fd
    pause(100)
    for fd in open: closeSocket(fd)
    peer.stop()

  test "a lookup that is answered in the same turn should not be reported twice":
    # A second packet for the event had the memory of the first, which was freed.
    for _ in 1 .. 20:
      let gaveUp = newFuture[void]("test.gaveUp")
      let first = newAsyncEvent()              # what the loop hears of first
      addEvent(first, proc(_: AsyncFD): bool =
        {.cast(gcsafe).}: gaveUp.complete()
        callSoon(proc() {.gcsafe.} = first.close())
        true)
      first.trigger()
      os.sleep(20)
      let looking = lookUpAsync("localhost", gaveUp)
      os.sleep(50)
      check within(looking, promptMs)
      pause(20)
