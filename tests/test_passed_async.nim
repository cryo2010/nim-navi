## Responses that another request follows, on the asyncdispatch client: passed_spec.nim.
import unittest
import std/[atomics, strutils]
import navi/asyncdispatch
import ./support_passed

const passedBackend = "asyncdispatch"

template scenario(body: untyped) =
  proc run() {.async.} = body
  waitFor run()
let noSink: BodySink = proc(data: string): Future[void] {.async.} = discard

include ./passed_spec
