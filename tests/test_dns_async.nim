## Silent name servers on asyncdispatch; see dns_spec.nim.
import unittest
when defined(posix) and compileOption("threads"):
  import std/[importutils, locks, monotimes, posix, strutils]
  from std/times import initDuration, inMilliseconds, `-`
  import navi/asyncdispatch
  import ./[support_heads, support_hops]
  import navi/backend/resolver {.all.}

  const backendName = "asyncdispatch"
  template sync(x: untyped): untyped = waitFor x
  proc givenUpLater(token: CancelToken) =
    let timer = sleepAsync(30)
    timer.addCallback(proc() {.gcsafe.} =
      {.cast(gcsafe).}: token.cancel())
  include ./dns_spec
