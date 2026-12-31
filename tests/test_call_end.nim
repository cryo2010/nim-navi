## The end of a call and its middleware on the sync client: call_end_spec.nim, and
## parallel(), which only this client has.
import unittest
import std/[importutils, monotimes, times, os, strutils, atomics]
import navi
from navi/core/response import initResponse
import ./support_hops

const endBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body
template pause(ms: int) = sleep(ms)
template middleware(name, ctx, body: untyped) =
  proc name(ctx: NaviContext) = body

include ./call_end_spec

suite "the end of a batch and its middleware (sync)":
  test "timeouts.total ends parallel() as well":
    let api = newApi(300, forEver)
    expect TimeoutError: discard api.parallel([origin & "/silent", origin & "/ok"])
    let quiet = newApi(300, fallback)
    expect TimeoutError: discard quiet.parallel([origin & "/silent"])
    quiet.close()
    api.close()

suite "the error of an ended call (sync)":
  test "it is not linked to itself when a middleware asks again while it handles it":
    # Such a cycle is never freed, and stays the current exception.
    privateAccess(Exception)
    var links = 0
    middleware(asksInExcept, ctx):
      try: ctx.next()
      except CatchableError: ctx.next()
    middleware(counting, ctx):
      try: ctx.next()
      except CatchableError as e:
        var at: ref Exception = e
        while at != nil and links < 100:
          inc links
          at = at.up
        raise
    let api = newApi(100, counting, asksInExcept)
    endsWith("TimeoutError"): api.get(origin & "/silent")
    check links in 1 ..< 100
    api.close()
