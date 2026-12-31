## The end of a WebSocket, on chronos; see ws_end_spec.nim.
import unittest
import std/[heapqueue, os, sequtils, strutils]
import pkg/chronos
import navi/chronos as navic
import ./support_tls
import ./support_ws
import ./support_wspeer

const backendName = "chronos"
proc within[T](fut: Future[T], ms: int): Future[T] {.async.} =
  doAssert await withTimeout(fut, ms.milliseconds)
  return fut.read()

proc pause(ms: int): Future[void] {.async.} = await sleepAsync(ms.milliseconds)
proc pendingTimers(): int = getThreadDispatcher().timers.len

include ./ws_end_spec

suite "a cancelled receive on a WebSocket, chronos":
  for streamed in [false, true]:
    test "it should lose nothing, streamed: " & $streamed:
      var th: Thread[WsSrv]
      var port: int
      startWsHalves(th, port)
      proc run(): Future[(seq[string], int)] {.async.} =
        let ws = await open(port)
        proc take(): Future[string] {.async.} =
          if not streamed: return (await ws.receive()).data
          let r = await ws.stream()            # a whole frame, so nothing is awaited here
          if r.kind != wmClose: return await r.readChunk()
        var attempts = 0
        while true:
          let taking = take()
          inc attempts
          # Until about the moment the next piece is due: both orders come up.
          for _ in 0 .. attempts mod 5:
            if not taking.finished: await sleepAsync(1.milliseconds)
          if not taking.finished:
            await taking.cancelAndWait()
          if taking.completed:
            let data = taking.read()
            if data.len == 0: break
            result[0].add data
          else: inc result[1]
      let (got, cancelled) = waitFor run()
      joinThread(th)
      check cancelled > 20
      var expected: seq[string]
      for i in 0 ..< 150: expected.add $i
      check got == expected
