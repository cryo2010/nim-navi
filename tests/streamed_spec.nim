## Shared spec: what `stream()`, sinks and `sse()` make of a response, on every native
## client over h1 and h2. Instantiated by test_streamed.nim, test_streamed_async.nim and
## test_streamed_chronos.nim, which import their client and define `streamedBackend` and
## the shims `scenario` and `sinkOf`.
let origins = startStreamed()

proc newApi(cap = 0): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.timeouts.total = 20_000
  cfg.maxResponseBytes = cap
  newNavi(cfg)

type How = enum buffered, streamed, sunk

template outcome(api: Navi, url: string, how: How): string =
  ## Status and body, or the name of the error.
  block:
    var got = ""
    try:
      case how
      of buffered:
        let res = await api.get(url)
        got = $res.status & " " & res.body
      of sunk:
        let res = await api.get(url, sink = sinkOf(proc(data: string): bool =
          got.add data
          true))
        got = $res.status & " " & got
      of streamed:
        let sr = await api.stream(GET, url)
        got = $sr.status & " "
        try:
          while true:
            let piece = await sr.readChunk()
            if piece.len == 0: break
            got.add piece
        finally: await sr.close()
    except CatchableError as e: got = $e.name
    got

suite "streamed responses (" & streamedBackend & ")":
  test "a small body that expands to a large one should arrive in small pieces (#553)":
    scenario:
      for origin in origins:
        checkpoint origin
        let api = newApi()
        let sr = await api.stream(GET, origin & "/bomb")
        var total, largest = 0
        while true:
          let piece = await sr.readChunk()
          if piece.len == 0: break
          total += piece.len
          largest = max(largest, piece.len)
        await sr.close()
        check total == bombSize
        check largest <= 64 * 1024

        var calls = 0
        let first = sinkOf(proc(data: string): bool =
          inc calls
          largest = max(largest, data.len)
          false)                             # enough
        let res = await api.get(origin & "/bomb", sink = first)
        check res.bodyTruncated
        check calls == 1
        check largest <= 64 * 1024
        await api.close()

  test "every coding of a list should be undone, as for a buffered response (#554)":
    scenario:
      for origin in origins:
        for (path, want) in {"/stacked": """200 {"ok":true}""",
                             "/stacked-lines": """200 {"ok":true}""",
                             "/five": """200 {"ok":true}""",
                             "/stacked-cut": "IOError", "/six": "ValueError",
                             "/unknown": "200 as it is"}:
          for how in How:
            checkpoint origin & path & " " & $how
            let api = newApi()
            check api.outcome(origin & path, how) == want
            await api.close()

  test "maxResponseBytes should count decoded bytes only (#564)":
    scenario:
      for origin in origins:
        for path in ["/stacked", "/five"]:           # 11 bytes; larger on the wire
          for how in How:
            for (cap, want) in {11: """200 {"ok":true}""", 10: "ResponseTooLargeError"}:
              checkpoint origin & path & " " & $how & " " & $cap
              let api = newApi(cap)
              check api.outcome(origin & path, how) == want
              await api.close()

  when streamedBackend == "sync":        # its producers run inside of `readChunk`
    test "a handle that its own body producer closes or drops should not crash (#559)":
      for origin in origins:
        for (way, want) in {"close": "one", "close, late trailers": "one",
                            "drop": "onetwo, IOError", "client.close": "onetwo",
                            "read": "onetwo"}:
          checkpoint origin & " " & way
          let api = newApi()
          var sr: StreamResponse
          var late = 0
          var got = ""
          proc act() =
            if sr == nil or got.len == 0: return
            inc late
            if late != 5: return
            case way
            of "drop": sr = nil
            of "client.close": api.close()
            of "read":
              expect IOError: discard sr.readChunk()
            else: sr.close()
          let producer: BodyProducer = proc(): string =
            {.cast(gcsafe), cast(raises: [CatchableError]).}:
              if way != "close, late trailers": act()
              elif got.len > 0: late = 4
              result = if late == 4 and way == "close, late trailers": "" else: "x"
          let trailers: TrailerProducer = proc(): Headers =
            {.cast(raises: [CatchableError]).}: act()
          sr = api.stream(POST, origin & "/slow", body = producer, trailersAtEnd = trailers)
          try:
            while true:
              let piece = sr.readChunk()
              if piece.len == 0: break
              got.add piece
          except CatchableError as e: got.add ", " & $e.name
          check got == want
          if sr != nil: sr.close()
          if way != "client.close":
            check api.outcome(origin & "/", buffered) == "200 ok"
          api.close()

  when streamedBackend != "sync":
    test "a second readChunk while one is pending should raise, not take its place (#564)":
      scenario:
        for origin in origins:
          checkpoint origin
          let api = newApi()
          let sr = await api.stream(GET, origin & "/slow")
          check (await sr.readChunk()) == "one"
          let pending = sr.readChunk()
          expect IOError: discard await sr.readChunk()
          check (await pending) == "two"
          check (await sr.readChunk()) == ""
          await api.close()

    test "what ends an event stream should wake a next that waits to reconnect (#557)":
      scenario:
        for origin in origins:
          for way in ["close", "cancel", "client.close"]:
            checkpoint origin & " " & way
            let api = newApi()
            let token = newCancelToken()
            let s = await api.sse(origin & "/events", retryMs = 20_000, cancel = token)
            check (await s.next()).isSome
            let pending = s.next()
            await sleepAsync(ms(50))
            check not pending.finished
            case way
            of "close": await s.close()
            of "cancel": token.cancel()
            else: await api.close()
            var got = "nothing"
            try:
              if await pending.withTimeout(ms(5_000)):
                got = if (await pending).isNone: "none" else: "an event"
            except CatchableError as e: got = $e.name
            check got == (if way == "cancel": "RequestCancelledError" else: "none")
            await s.close()
            await api.close()

    test "an exception of the body producer should arrive as it is (#562)":
      type OwnError = object of CatchableError
      proc producer(chunks: int): AsyncBodyProducer =
        ## That many, then an error; or, if it is 0, the end of the body.
        var left = chunks
        return proc(): Future[string] {.async.} =
          await sleepAsync(ms(5))
          if chunks == 0: return ""
          dec left
          if left < 0: raise newException(OwnError, "own")
          return "x"
      proc lateTrailers(): Headers {.raises: [CatchableError].} =
        raise newException(OwnError, "own")
      scenario:
        for origin in origins:
          for how in ["request", "stream", "trailersAtEnd"]:
            checkpoint origin & " " & how
            let api = newApi()
            var got = "a response"
            try:
              case how
              of "request": discard await api.post(origin & "/silent", producer(2))
              of "stream": discard await api.stream(POST, origin & "/silent", body = producer(2))
              else: discard await api.stream(POST, origin & "/silent", body = producer(0),
                                             trailersAtEnd = lateTrailers)
            except CatchableError as e: got = $e.name
            check got == "OwnError"
            await api.close()

    test "a body whose handle is closed under a pending read is not complete (#558)":
      scenario:
        for origin in origins:
          for drained in [false, true]:
            checkpoint origin & " drained: " & $drained
            let api = newApi()
            let sr = await api.stream(GET, origin & "/held")
            check (await sr.readChunk()) == "one"
            proc finish() {.async.} =
              if drained: await sr.drain(voidSink())
              else: discard await sr.readChunk()
            let pending = finish()
            await sleepAsync(ms(20))
            await sr.close()
            var got = "a complete body"
            try: await pending
            except CatchableError as e: got = $e.name
            check got == "IOError"
            await api.close()

    test "closing an event stream under a pending next should end that one (#558)":
      scenario:
        for origin in origins:
          checkpoint origin
          let api = newApi()
          for round in 1 .. 40:
            let s = await api.sse(origin & "/events", retryMs = 1, minRetryMs = 1)
            var pending = @[s.next(), s.next(), s.next()]
            for _ in 1 .. round mod 8:
              await sleepAsync(ms(1))
              for p in pending.mitems:           # it reconnects all the time
                if p.finished: p = s.next()
            await s.close()
            for p in pending:
              let inTime = await p.withTimeout(ms(5_000))
              check inTime
              discard await p                    # an event or none
            check (await s.next()).isNone
          await api.close()

  test "a 204 should end an event stream for good (#564)":
    scenario:
      for origin in origins:
        checkpoint origin
        hits.store(0)
        let api = newApi()
        let s = await api.sse(origin & "/events-once", retryMs = 1, minRetryMs = 1)
        let ev = await s.next()
        check ev.isSome and ev.get.data == "last"
        check (await s.next()).isNone
        check (await s.next()).isNone
        check hits.load == 2
        await s.close()
        await api.close()

  test "maxResponseBytes should end it in between (#553)":
    scenario:
      for origin in origins:
        checkpoint origin
        let api = newApi(cap = 200_000)
        let sr = await api.stream(GET, origin & "/bomb")
        var total = 0
        expect ResponseTooLargeError:
          while true:
            let piece = await sr.readChunk()
            if piece.len == 0: break
            total += piece.len
        await sr.close()
        check total in 100_000 .. 200_000
        await api.close()
