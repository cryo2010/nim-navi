## Deadlines across the requests of one call, on the chronos client: hops_spec.nim.
import unittest
import std/[monotimes, options, strutils, atomics]
from std/times import inMilliseconds
import navi/chronos
from navi/backend/chronos import gracefulShutdown
from navi/core/cookies import newCookieJar
import ./support_hops

const hopsBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()

proc asking(ctx: NaviContext): Future[void] {.async.} =
  for _ in 0 .. 4:
    try: await ctx.next()
    except TimeoutError: discard
  await ctx.next()

include ./hops_spec

suite "closing a connection (chronos)":
  test "a cancellation that arrives meanwhile is not lost":
    # It was, so an expired timeout did not end a stream that was between two redirects.
    proc closeAndGoOn(transport: StreamTransport) {.async.} =
      await gracefulShutdown(transport)
      await sleepAsync(5.seconds)                # the next hop
    proc run(at: TransportAddress): Future[bool] {.async.} =
      let transport = await connect(at)
      let work = closeAndGoOn(transport)         # runs up to its first wait
      let start = Moment.now()
      await work.cancelAndWait()
      result = work.cancelled and Moment.now() - start < 3.seconds
      await transport.closeWait()
    check waitFor run(initTAddress(origin["http://".len .. ^1]))
