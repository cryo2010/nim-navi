## Failing connects on asyncdispatch; see dead_address_spec.nim.
import unittest
import std/[monotimes, nativesockets, net, strutils]
from std/times import inMilliseconds
import navi/asyncdispatch

const backendName = "asyncdispatch"
template sync(x: untyped): untyped = waitFor x
proc givenUpLater(token: CancelToken) =
  let timer = sleepAsync(30)
  timer.addCallback(proc() {.gcsafe.} =
    {.cast(gcsafe).}: token.cancel())

include ./dead_address_spec
