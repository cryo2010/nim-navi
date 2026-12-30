## Silent name servers on chronos; see dns_spec.nim.
import unittest
when defined(posix) and compileOption("threads"):
  import std/[importutils, locks, monotimes, posix, strutils]
  from std/times import initDuration, inMilliseconds, `-`
  import navi/chronos
  import ./[support_heads, support_hops]
  import navi/backend/resolver {.all.}

  const backendName = "chronos"
  template sync(x: untyped): untyped = waitFor x
  proc givenUpLater(token: CancelToken) =
    let timer = sleepAsync(30.milliseconds)
    timer.addCallback(proc(udata: pointer) {.gcsafe.} =
      {.cast(gcsafe).}: token.cancel())
  include ./dns_spec
