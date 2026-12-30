## Unusable URLs on the sync client; see bad_url_spec.nim.
import unittest
import std/[monotimes, strutils, times]
import navi
import ./support_heads

const backendName = "sync"
template sync(x: untyped): untyped = x
proc rewriteTo(url: string): NaviMiddleware =
  result = proc(ctx: NaviContext) =
    ctx.req.url = parseUrl(url)
    ctx.next()

include ./bad_url_spec
