## The end of a call and its middleware on the asyncdispatch client: call_end_spec.nim.
import unittest
import std/[monotimes, times, strutils, atomics]
import navi/asyncdispatch
import navi/asyncdispatch/mw
from navi/core/response import initResponse
import ./support_hops

const endBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} = body
  waitFor run()
template waitMs(ms: int): int = ms
template pause(ms: int) = await sleepAsync(ms)
template after(ms: int, body: untyped) =
  proc later() {.async.} =
    await sleepAsync(ms)
    body
  asyncCheck later()
template middleware(name, ctx, body: untyped) =
  proc name(ctx: NaviContext): Future[void] {.async.} = body

include ./call_end_spec
