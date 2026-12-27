## The sync client's pooled HTTP/2 connections, against the origin in support_h2idle.nim:
## one that the server closed or gave up while it was idle takes no request, and
## `parallel()` never returns a response that did not arrive. (The async clients read
## their h2 connections all the time: see test_h2_close_drain.nim.)
import unittest
import std/[atomics, monotimes, os, strutils, times]
import navi
import ./support_h2idle
from ./support_idle import startOrigin, proxied, proxyIdle

let
  origin = startH2Origin()
  proxy = support_idle.startOrigin(tls = true, proxy = true)
var ids = 0

proc newApi(noReplay = true, limit = 0, viaProxy = false): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.http = {H1, H2}
  cfg.prefixUrl = origin
  cfg.retry.limit = limit
  cfg.retry.noReplay = noReplay
  cfg.timeouts.total = 10_000
  if viaProxy:
    cfg.proxy = proxy
    cfg.tls.caFile = currentSourcePath.parentDir / "fixtures" / "tls" / "localhost.cert.pem"
  newNavi(cfg)

proc settle() =
  ## Until the origin has sent all that follows its answers, and it has arrived.
  var naps = 0
  while not settled() and naps < 2000: (sleep(5); inc naps)
  proxyIdle.store(0)               # the proxy holds things back for a while
  while proxied.load > 0 and proxyIdle.load < 5 and naps < 2000: (sleep(5); inc naps)
  sleep(50)

proc fresh(route: string): string =
  ## `route` with an ID that no request has used yet.
  inc ids
  "/" & route & "/" & $ids

proc conn(body: string): string = body.split(' ')[0]
proc path(body: string): string = body.split(' ')[1]

proc batch(api: Navi, paths: varargs[string]): seq[Response] =
  var targets: seq[string]
  for p in paths: targets.add origin & p
  result = api.parallel(targets)
  # What no test may ever see: a response that nobody sent.
  for i, r in result:
    checkpoint "answer " & $i & ": " & $r.status & " [" & r.body & "]"
    check r.status == 200
    check r.body.path == paths[i]

for viaProxy in [false, true]:
  suite "idle h2 connections (sync" & (if viaProxy: ", TLS in TLS)" else: ")"):
    for p in ["/ok", "/news", "/half"]:
      test "a healthy connection is reused, and what waits on it is taken in: " & p:
        let api = newApi(viaProxy = viaProxy)
        let first = api.get(p).body
        settle()
        let second = api.post("/ok", body = "x").body
        check second.conn == first.conn
        settle()
        if p != "/ok":                    # (the preface's ACK, then the answers)
          check api.get("/ok").body.split(' ')[2].parseInt >
                (if p == "/news": 2 else: 1)
        api.close()

    for p in ["/bye", "/cut", "/goaway", "/broken", "/shut"]:
      test "a connection that is over or unusable is not used: " & p:
        let api = newApi(viaProxy = viaProxy)
        proc spent(): string =
          result = api.get(p).body.conn
          settle()
        # noReplay is on: a request that meets the dead connection fails.
        var last = spent()
        check api.post("/ok", body = "x").body.conn != last
        last = spent()
        var all = ""
        let sr = api.stream(POST, "/ok", body = "x")
        sr.each(c): all.add c
        check all.conn != last
        last = spent()
        check api.batch("/ok", "/ok")[0].body.conn != last
        api.close()

suite "an idle h2 connection that never falls silent (sync)":
  test "it does not hold up the next request":
    # Whether that finds more waiting than it is ready to take, and goes elsewhere, or finds
    # a moment of silence, and fails on a server that only talks, is up to the scheduler.
    for how in ["request", "stream", "parallel"]:
      checkpoint how
      let api = newApi()
      api.config.timeouts.total = 2000
      discard api.get("/pings")
      sleep(100)
      let t0 = getMonoTime()
      try:
        case how
        of "request": check api.post("/ok", body = "x").status == 200
        of "stream":
          let sr = api.stream(POST, "/ok", body = "x")
          sr.drain(proc(c: string) = discard)
          check sr.status == 200
        else: check api.batch("/ok", "/ok").len == 2
      except IOError as e: checkpoint e.msg     # `TimeoutError` as well
      check (getMonoTime() - t0).inSeconds < 5
      api.close()

suite "parallel() over h2 (sync)":
  test "a pooled connection that ended while idle":
    let api = newApi()
    for p in ["/bye", "/cut", "/goaway"]:
      discard api.get(p)
      settle()
      let got = api.batch("/ok", "/ok")
      check got[0].body.conn == got[1].body.conn
    api.close()

  test "a pooled connection that ends under the batch: sent again on a fresh one":
    let api = newApi(noReplay = false)
    let first = api.get("/ok").body
    let got = api.batch("/ok", fresh("die"), "/ok")
    check got[1].body.conn != first.conn
    api.close()

  test "... but not with noReplay":
    let api = newApi()
    discard api.get("/ok")
    let before = requests.load
    expect KeepAliveRaceError: discard api.batch("/never", "/ok")
    check requests.load - before <= 2
    api.close()

  test "a fresh connection that ends unanswered is an error, or retried by the policy":
    let api = newApi(noReplay = false)
    expect KeepAliveRaceError: discard api.batch("/never")
    api.config.retry.limit = 1
    let before = requests.load
    expect KeepAliveRaceError: discard api.batch("/never")
    check requests.load - before == 2
    discard api.batch(fresh("die"), "/ok")
    api.close()

  test "a GOAWAY that leaves requests out: they go to the next connection":
    # Without a retry to spend, since the server says that it did not process them.
    let api = newApi(noReplay = false)
    let id = fresh("two")
    let got = api.batch(id, id, id, id, id, id, id)
    check got[0].body.conn == got[1].body.conn
    check got[6].body.conn != got[0].body.conn
    api.close()

  test "a refused stream is sent again":
    let api = newApi(noReplay = false, limit = 1)
    discard api.batch("/ok", fresh("refuse"), "/ok")
    discard api.batch(fresh("refuse"))
    api.config.retry.noReplay = true
    api.config.retry.limit = 0
    expect UnprocessedError: discard api.batch(fresh("refuse"), "/ok")
    api.close()

  test "a response that is cut short, reset or malformed is an error":
    let api = newApi(noReplay = false)
    for p in ["/begun", "/reset", "/short"]:
      checkpoint p
      expect IOError: discard api.batch("/ok", p)
    api.close()

  test "one over maxResponseBytes is an error, by the client's current limit":
    let api = newApi(noReplay = false)
    discard api.batch("/ok", "/ok")
    api.config.maxResponseBytes = 3
    expect ResponseTooLargeError: discard api.batch("/ok")
    api.close()

  test "timeouts end a batch that is not answered":
    let api = newApi(noReplay = false)
    api.config.timeouts.total = 300
    let t0 = epochTime()
    expect TimeoutError: discard api.batch("/ok", "/silent")
    discard api.batch("/ok")
    expect TimeoutError: discard api.batch("/ok", "/silent")      # on a pooled one
    check epochTime() - t0 < 2
    api.close()

  test "timeouts.total covers the origins of a batch together":
    let api = newApi(noReplay = false)
    api.config.timeouts.total = 1000
    discard api.batch("/slow")
    expect TimeoutError: discard api.parallel([origin & "/slow", startH2Origin() & "/slow"])
    api.close()
