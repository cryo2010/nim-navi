## Failing connects on chronos; see dead_address_spec.nim.
import unittest
import std/[monotimes, nativesockets, net, strutils]
from std/times import inMilliseconds
import navi/chronos

const backendName = "chronos"
template sync(x: untyped): untyped = waitFor x
proc givenUpLater(token: CancelToken) =
  let timer = sleepAsync(30.milliseconds)
  timer.addCallback(proc(udata: pointer) {.gcsafe.} =
    {.cast(gcsafe).}: token.cancel())

include ./dead_address_spec
