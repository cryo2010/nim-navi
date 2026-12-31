## Responses that another request follows, on the sync client: passed_spec.nim, and
## parallel(), which only this client has.
import unittest
import std/[atomics, strutils]
import navi
import ./support_passed

const passedBackend = "sync"

template await(x: untyped): untyped = x
template scenario(body: untyped) =
  block: body
let noSink = proc(data: string) = discard

include ./passed_spec

suite "bodies of responses that are not the last (parallel)":
  for version in [H1, H2]:
    test "one that does not end does not hold the batch, " & $version:
      let api = newApi(version)
      var targets: seq[string]
      for how in ["hang", "flood", "long", "small"]:
        for status in [302, 401, 503]: targets.add passing & "/" & how & "/" & $status
      for i, r in api.parallel(targets):
        checkpoint targets[i]
        check r.status == 200 and r.body == "fine"
      api.close()

    test "one that ends soon leaves the connection as it is, " & $version:
      let api = newApi(version)
      connections.store(0)
      resets.store(0)
      for r in api.parallel([passing & "/small/302", passing & "/small/401",
                             passing & "/small/503"]): check r.body == "fine"
      check connections.load == 1
      check resets.load == 0
      api.close()

    test "a body that somebody gets is waited for, " & $version:
      let api = newApi(version)
      api.config.maxRedirects = 0
      api.config.auth = Auth()
      api.config.retry.maxDelay = 60_000
      for r in api.parallel([passing & "/slow/302", passing & "/slow/401",
                             passing & "/slow/503/late"]): check r.body == "body"
      # One that could be retried in time, were it not for another.
      forget()
      for r in api.parallel([passing & "/small/503/late", passing & "/small/503"]):
        check r.status == 503 and r.body == "body" and not r.bodyTruncated
      api.close()
