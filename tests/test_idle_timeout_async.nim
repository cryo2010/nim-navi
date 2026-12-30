## `idleConnTimeout` on the asyncdispatch client: idle_timeout_spec.nim.
import unittest
import navi/asyncdispatch

const idleBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}: body
  waitFor run()
template step(name, body: untyped) =
  proc name() {.async.} =
    {.cast(gcsafe).}: body
proc nap(ms: int): Future[void] = sleepAsync(ms)

include ./idle_timeout_spec

suite "idleConnTimeout and the event loop":
  test "a poll loop runs out of work once the connections are closed":
    proc one() {.async.} =
      let api = newApi(100)
      discard await api.get(startOrigin(tls = false) & "/ok")
    waitFor one()
    var turns = 0
    while hasPendingOperations() and turns < 1000:
      poll()
      inc turns
    check not hasPendingOperations()
    check turns < 1000                       # it slept in between
