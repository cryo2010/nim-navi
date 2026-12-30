## Deadlines across the requests of one call, on the asyncdispatch client: hops_spec.nim.
import unittest
import std/[monotimes, times, options, strutils, atomics]
import navi/asyncdispatch
from navi/core/cookies import newCookieJar
import ./support_hops

const hopsBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} = body
  waitFor run()

proc asking(ctx: NaviContext): Future[void] {.async.} =
  for _ in 0 .. 4:
    try: await ctx.next()
    except TimeoutError: discard
  await ctx.next()

include ./hops_spec
