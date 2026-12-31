## The end of a call and its middleware on the sync client: call_end_spec.nim, and
## parallel(), which only this client has.
import unittest
import std/[monotimes, times, os, strutils, atomics]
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
