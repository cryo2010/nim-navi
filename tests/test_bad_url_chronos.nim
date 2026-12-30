## Unusable URLs on chronos; see bad_url_spec.nim.
import unittest
import std/[monotimes, strutils, times]
import navi/chronos
import ./support_heads

const backendName = "chronos"
template sync(x: untyped): untyped = waitFor x
proc rewriteTo(url: string): NaviMiddleware =
  result = proc(ctx: NaviContext) {.async.} =
    ctx.req.url = parseUrl(url)
    await ctx.next()

include ./bad_url_spec
