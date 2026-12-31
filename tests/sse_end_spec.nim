## Shared spec: how an event stream ends, on every native client. Instantiated by
## test_sse_end.nim, test_sse_end_async.nim and test_sse_end_chronos.nim, which import
## their client and define `sseBackend` and the shims `scenario` and, on chronos, `nap`.
import std/[os, strutils, times]

let sseBase = startSseServer()

template failureOf(body: untyped): string =
  ## Name and first line of the message of what `body` raises, "" when nothing.
  block:
    var got = ""
    try: body
    except CatchableError as e: got = $e.name & ": " & e.msg.split('\n')[0]
    got

suite "the end of an event stream (" & sseBackend & ")":
  test "after an error every next raises it, and none tells of an end":
    scenario:
      for (path, want) in [("/cut", "IOError"), ("/huge", "ValueError"),
                           ("/silent", "TimeoutError")]:
        checkpoint path
        let api = newNavi()
        let s = await api.sse(sseBase & path, reconnect = false,
                              idleTimeoutMs = if path == "/silent": 300 else: 10_000)
        check (await s.next()).get.data == "one"
        let first = failureOf: discard await s.next()
        check want in first
        for _ in 1 .. 2:
          let again = failureOf: discard await s.next()
          check again == first
        await s.close()
        await api.close()

  test "an error that is raised again and again does not grow":
    scenario:
      let api = newNavi()
      let events = await api.sse(sseBase & "/cut", reconnect = false)
      let body = await api.stream.get(sseBase & "/cut")
      check (await events.next()).get.data == "one"
      var sizes: seq[int]
      for i in 1 .. 400:
        try:
          if i mod 2 == 0: discard await events.next()
          else: discard await body.readChunk()
        except CatchableError as e:
          if i in [20, 21, 399, 400]: sizes.add e.getStackTraceEntries.len + e.msg.len
      check sizes.len == 4
      check max(sizes) < 2 * max(sizes[0], sizes[1]) + 500
      await events.close()
      await body.close()
      await api.close()

  test "a tripped token ends the stream for good, reconnecting or not":
    scenario:
      for reconnect in [false, true]:
        for path in ["/silent", "/cut"]:
          checkpoint path & " " & $reconnect
          let api = newNavi()
          let token = newCancelToken()
          let s = await api.sse(sseBase & path, reconnect = reconnect, cancel = token,
                                retryMs = 1, minRetryMs = 1, idleTimeoutMs = 5000)
          check (await s.next()).get.data == "one"
          token.cancel()
          let t0 = epochTime()
          for _ in 1 .. 2:
            let why = failureOf: discard await s.next()
            check "RequestCancelledError" in why
          check epochTime() - t0 < 2
          await s.close()
          await api.close()

  test "a reconnect that can never succeed ends the stream with its error":
    scenario:
      let events = answer(200, "Content-Type: text/event-stream\r\n", "data: one\n\n")
      let peer = startHeads(events, answer(302, "Location: ftp://127.0.0.1/\r\n"), events)
      let api = newNavi()
      let s = await api.sse("http://127.0.0.1:" & $peer.port & "/", retryMs = 1, minRetryMs = 1)
      check (await s.next()).get.data == "one"
      for _ in 1 .. 2:
        let why = failureOf: discard await s.next()
        check "UrlError" in why
      await s.close()
      await api.close()
      check peer.finish().len == 2

  test "a stream that the server ends, or the caller closes, has no next event":
    scenario:
      let api = newNavi()
      let s = await api.sse(sseBase & "/paced", reconnect = false)
      var got: seq[string]
      while true:
        let ev = await s.next()
        if ev.isNone: break
        got.add ev.get.data
      check got == @["one", "0", "1", "2", "3"]
      check (await s.next()).isNone
      let shut = await api.sse(sseBase & "/silent", reconnect = false)
      await shut.close()
      check (await shut.next()).isNone
      await api.close()

  test "the time that the caller takes is no silence of the server":
    scenario:
      let api = newNavi()
      for how in ["awaits", "blocks", "blocks a next"]:
        checkpoint how
        let s = await api.sse(sseBase & "/paced", reconnect = false, idleTimeoutMs = 400)
        var got: seq[string]
        while true:
          let pending = s.next()
          if how == "blocks a next": os.sleep(600)   # what comes meanwhile is there in time
          let ev = await pending
          if ev.isNone: break
          got.add ev.get.data
          if how == "awaits": await nap(600)
          elif how == "blocks": os.sleep(600)
        check got == @["one", "0", "1", "2", "3"]
        await s.close()
      await api.close()

  test "a handle that the caller has closed writes nothing more":
    scenario:
      let api = newNavi()
      let events = await api.sse(sseBase & "/silent", reconnect = false)
      var pulled = 0
      let more: BodyProducer = proc(): string =    # the server never reads the body
        inc pulled
        if pulled < 5: "more" else: ""
      let body = await api.stream(POST, sseBase & "/silent", body = more)
      check (await body.readChunk()).len > 0
      await events.close()
      await body.close()
      let heirs = startHeirs()
      for _ in 1 .. 2:
        check (await events.next()).isNone
        check (await body.readChunk()).len == 0
        await events.close()
        await body.close()
      let why = failureOf:
        body.each(c): discard c.len
      check why.len > 0
      check heirs.strayBytes == 0
      await api.close()

  when sseBackend == "chronos":
    test "the waiting of cancelled nexts adds up":
      scenario:
        let api = newNavi()
        let s = await api.sse(sseBase & "/silent", reconnect = false, idleTimeoutMs = 400)
        check (await s.next()).get.data == "one"
        let start = epochTime()
        var why = ""
        while why.len == 0 and epochTime() - start < 5:
          let pending = s.next()
          await nap(50)
          if not pending.finished: await pending.cancelAndWait()
          if not pending.cancelled:
            why = failureOf: discard await pending
        check "TimeoutError" in why
        check epochTime() - start in 0.35 .. 2.0
        await api.close()

    test "a next that is cancelled takes no event with it":
      scenario:
        for idle in [0, 5000]:
          let api = newNavi()
          let s = await api.sse(sseBase & "/paced", reconnect = false, idleTimeoutMs = idle)
          var got: seq[string]
          var cancelled = 0
          while true:
            let pending = s.next()
            await nap(20)
            if not pending.finished:
              await pending.cancelAndWait()
            if not pending.completed:
              inc cancelled
              continue
            let ev = pending.value
            if ev.isNone: break
            got.add ev.get.data
          check cancelled > 10
          check got == @["one", "0", "1", "2", "3"]
          await api.close()
