## `idleConnTimeout` on the asyncdispatch client: idle_timeout_spec.nim.
import unittest
import std/[heapqueue, monotimes, times]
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

import ./support_idle
when defined(ssl): import ./support_h2answer
proc quietApi(idleMs: int): Navi =
  var cfg = initNaviConfig()
  cfg.idleConnTimeout = idleMs
  newNavi(cfg)

# (First: a connection of the tests below may leave the timer of its keepalive behind.)
suite "idleConnTimeout and the event loop":
  test "a poll loop runs out of work once the connections are closed":
    let url = startOrigin(tls = false) & "/ok"
    proc one(idleMs: int) {.async.} =
      let api = quietApi(idleMs)
      discard await api.get(url)
    for idleMs in [100, 60_000]:             # the client is dropped long before the second
      waitFor one(idleMs)
      GC_fullCollect()
      var turns = 0
      let start = getMonoTime()
      while hasPendingOperations() and turns < 1000 and
            (getMonoTime() - start).inSeconds < 8:
        poll()
        inc turns
      check not hasPendingOperations()
      check turns < 1000                     # it slept in between

  test "however many requests there are, one timer waits":
    let url = startOrigin(tls = false) & "/ok"
    proc timers(requests: int): Future[int] {.async.} =
      let api = quietApi(60_000)
      for i in 0 ..< requests: discard await api.get(url)
      result = getGlobalDispatcher().timers.len
      await api.close()
    let one = waitFor timers(1)
    check waitFor(timers(20)) <= one + 1     # (that of the first client may be left)

  when defined(ssl):
    test "a very short timeout does not keep the loop busy":
      var cfg = initNaviConfig()
      cfg.tls.insecureSkipVerify = true
      cfg.idleConnTimeout = 1
      let api = newNavi(cfg)
      let sr = waitFor api.stream(GET, startAnswers() & "/open")
      var turns = 0
      let start = getMonoTime()
      while (getMonoTime() - start).inMilliseconds < 500:
        poll()
        inc turns
      check turns < 100
      waitFor sr.close()
      waitFor api.close()

include ./idle_timeout_spec
