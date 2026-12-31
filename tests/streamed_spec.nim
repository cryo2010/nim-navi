## Shared spec: what `stream()`, sinks and `sse()` make of a response, on every native
## client over h1 and h2, or over the h3 origin that NAVI_STREAMED_H3 names
## (tests/interop/http3/run.sh). Instantiated by test_streamed.nim, test_streamed_async.nim and
## test_streamed_chronos.nim, which import their client and define `streamedBackend` and
## the shims `scenario`, `sinkOf` and `producerOf`.
when defined(naviHttp3):
  import navi/core/altsvc

let h3Origin = getEnv("NAVI_STREAMED_H3")
let origins = if h3Origin.len > 0: @[h3Origin] else: @(startStreamed())

proc newApi(cap = 0, total = 20_000): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.timeouts.total = total
  cfg.maxResponseBytes = cap
  result = newNavi(cfg)
  when defined(naviHttp3):
    if h3Origin.len > 0:              # (nothing listens on the TCP port)
      let port = h3Origin.split(':')[^1]
      privateAccess(typeof(result[]))
      result.altSvc.record("https", "127.0.0.1", parseInt(port),
                           "h3=\":" & port & "\"; ma=600")

template ask(origin, path: string): string =
  ## Control of the origin, on a connection of its own.
  block:
    let api = newApi()
    let res = await api.get(origin & path)
    await api.close()
    res.body

type How = enum buffered, streamed, sunk

var peakSeen = false
const shownBytes = 100            ## of a body: there is one of 1 GiB
let shortMs = if h3Origin.len > 0: 300 else: 50

template outcome(api: Navi, url: string, how: How, pieceMs = 0): string =
  ## Status and the start of the body, or the name of the error. To consume a piece of it
  ## takes `pieceMs`.
  block:
    var got = ""
    try:
      case how
      of buffered:
        let res = await api.get(url)
        got = $res.status & " " & res.body.substr(0, shownBytes)
      of sunk:
        let res = await api.get(url, sink = sinkOf(proc(data: string): bool =
          if got.len < shownBytes: got.add data
          os.sleep(pieceMs)
          true))
        got = $res.status & " " & got
      of streamed:
        let sr = await api.stream(GET, url)
        got = $sr.status & " "
        try:
          while true:
            let piece = await sr.readChunk()
            if piece.len == 0: break
            if got.len < shownBytes: got.add piece
            os.sleep(pieceMs)
        finally: await sr.close()
    except CatchableError as e: got = $e.name
    got

suite "streamed responses (" & streamedBackend & ")":
  test "a buffered body should not be copied on its way to the caller (#553)":
    # The first test, and one request, as each raises the peak. The buffer in which the body
    # grows takes four times its size, with what it has outgrown. Copies made that six to
    # seven on the async clients.
    # What came before counts too, so when the tests run again in one process, the first
    # run decides.
    scenario:
      let api = newApi()
      check (await api.get(origins[^1] & "/large")).body.len == largeSize
      when not defined(useMalloc):           # which does not count what is in use
        if not peakSeen: check getMaxMem() < 5 * largeSize
        peakSeen = true
      await api.close()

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

  test "timeouts.total should end a body that goes on expanding (#553)":
    scenario:
      for origin in origins:
        for how in How:
          checkpoint origin & " " & $how
          var got = ""
          for _ in 1 .. 20:
            let api = newApi()
            check api.outcome(origin & "/", buffered) == "200 ok"     # it is connected
            api.config.timeouts.total = shortMs
            got = api.outcome(origin & "/huge", how, pieceMs = 1)
            await api.close()
            # The sync client dials h3 anew. On a slow machine that takes more than its
            # share of the budget, and then nothing listens on the TCP port.
            if h3Origin.len == 0 or got != "IOError": break
          check got == "TimeoutError"
        when streamedBackend == "sync":
          if h3Origin.len == 0:                   # a batch does without h3
            let api = newApi(total = shortMs)
            expect TimeoutError: discard api.parallel([origin & "/huge"])
            api.close()

  test "a cancel token should end a body that goes on expanding (#553)":
    scenario:
      for origin in origins:
        checkpoint origin
        let api = newApi()
        let token = newCancelToken()
        var calls = 0
        let sink = sinkOf(proc(data: string): bool =
          inc calls
          token.cancel()
          true)
        var got = "a response"
        try: discard await api.get(origin & "/huge", sink = sink, cancel = token)
        except CatchableError as e: got = $e.name
        check got == "RequestCancelledError"
        check calls < 10_000               # of 16384. An async client may finish its turn
        when streamedBackend != "sync":
          let unlimited = newApi(total = 0)
          let late = newCancelToken()
          let pending = unlimited.get(origin & "/huge", cancel = late)
          await sleepAsync(ms(100))
          late.cancel()
          got = "a response"
          try: discard await pending
          except CatchableError as e: got = $e.name
          check got == "RequestCancelledError"
          await unlimited.close()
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

  test "decompress should apply from the next request on, on a connection that is up too (#646)":
    scenario:
      for origin in origins:
        let api = newApi()
        for decode in [true, false, true]:
          checkpoint origin & " " & $decode
          api.config.decompress = decode
          for how in How:
            check (api.outcome(origin & "/stacked", how) == "200 {\"ok\":true}") == decode
        await api.close()

  test "the headers should be those of the body that is handed out (#661)":
    # One that passes on both would else call plain bytes gzip, and cut them.
    proc shown(h: Headers): string =
      h.get("content-encoding", "none") & " " & h.get("content-length", "none")
    proc shown(h: Headers, body: string): string =
      h.shown & (if body == "{\"ok\":true}": " plain" elif body.len > 0: " encoded" else: "")
    template sent(api: Navi, verb: HttpVerb, url: string, how: How): string =
      block:
        var headers: Headers
        var body = ""
        try:
          case how
          of buffered:
            let res = await api.request(verb, url)
            headers = res.headers
            body = res.body
          of sunk:
            headers = (await api.request(verb, url, sink = sinkOf(proc(data: string): bool =
              body.add data
              true))).headers
          of streamed:
            let sr = await api.stream(verb, url)
            headers = sr.headers
            while true:
              let piece = await sr.readChunk()
              if piece.len == 0: break
              body.add piece
            check sr.headers.shown == headers.shown
            await sr.close()
        except HttpError as e:
          headers = e.response.headers
          body = e.response.body
        headers.shown(body)
    scenario:
      for origin in origins:
        let api = newApi()
        let raw = newApi()           # another client, as an h2 connection keeps to one way
        raw.config.decompress = false
        let coded = "gzip, br " & $stackedSize
        for how in How:
          checkpoint origin & " " & $how
          let size = if how == buffered: "11" else: "none"     # of what is yet to come
          for path in ["/sized", "/stacked", "/stacked-lines"]:
            check api.sent(GET, origin & path, how) == "none " & size & " plain"
          check api.sent(GET, origin & "/unknown", how) in
            ["gzip, compress none encoded", "gzip, compress 8 encoded"]
          check api.sent(HEAD, origin & "/sized", how) == coded
          # An error has the whole body, however it was asked for.
          if how != streamed:
            check api.sent(GET, origin & "/refused", how) == "none 11 plain"
          check raw.sent(GET, origin & "/sized", how) == coded & " encoded"
          if how != streamed:
            check raw.sent(GET, origin & "/refused", how) == coded & " encoded"
        await api.close()
        await raw.close()

  test "the body of a redirect should not be decoded (#662)":
    # It would take the memory of a bomb, or fail the request. passed_spec.nim has more.
    scenario:
      for origin in origins:
        let api = newApi(cap = 1000)
        for how in How:
          checkpoint origin & " " & $how
          check api.outcome(origin & "/moved", how) == "200 ok"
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

  test "a body producer may close a handle that it does not have yet (#559)":
    scenario:
      for origin in origins:
        checkpoint origin
        let api = newApi()
        var sr: StreamResponse
        var early = false
        # Not "/slow": that answers at once, and then nobody may ask for the body.
        sr = await api.stream(POST, origin & "/whole", body = producerOf(proc(): string =
          early = sr == nil
          when streamedBackend == "sync": sr.close()
          else: discard sr.close()
          ""))
        check sr.status == 200
        check early
        await sr.close()
        await api.close()

  when streamedBackend == "sync":        # its producers run inside of `readChunk`
    test "a handle that its own body producer closes or drops should not crash (#559)":
      for origin in origins:
        for (way, want) in {"close": "one", "close, late trailers": "one",
                            "drop": "onetwo", "client.close": "onetwo",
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
            discard ask(origin, "/go")
          let producer: BodyProducer = proc(): string =
            {.cast(gcsafe), cast(raises: [CatchableError]).}:
              if got.len == 0: sleep(1)      # or it fills the window before the answer
              if way != "close, late trailers": act()
              elif got.len > 0: late = 4
              result = if late == 4 and way == "close, late trailers": "" else: "x"
          let trailers: TrailerProducer = proc(): Headers =
            {.cast(raises: [CatchableError]).}: act()
          sr = api.stream(POST, origin & "/slow", body = producer, trailersAtEnd = trailers)
          try:
            while sr != nil:
              let piece = sr.readChunk()
              if piece.len == 0: break
              got.add piece
          except CatchableError as e: got.add ", " & $e.name
          check got == want
          if sr != nil: sr.close()
          if way != "client.close":
            check api.outcome(origin & "/", buffered) == "200 ok"
          api.close()

    test "an ended exchange should let go of its body producer (#559)":
      type Probe = object
        alive: ptr bool
      proc `=destroy`(p: Probe) =
        if p.alive != nil: p.alive[] = false
      for origin in origins:
        for way in ["close", "by the producer", "cancel"]:
          checkpoint origin & " " & way
          let api = newApi()
          let token = newCancelToken()
          var alive = true
          var got = 0
          proc open(): StreamResponse =
            let probe = (ref Probe)(alive: addr alive)
            var sr: StreamResponse
            let producer: BodyProducer = proc(): string =
              {.cast(gcsafe), cast(raises: [CatchableError]).}:
                doAssert probe.alive[]
                if got == 0: sleep(1)
                elif way == "by the producer": sr.close()
              "x"
            sr = api.stream(POST, origin & "/slow", body = producer, cancel = token)
            sr
          let sr = open()
          got += sr.readChunk().len
          case way
          of "close": sr.close()
          of "cancel":
            token.cancel()
            expect RequestCancelledError: discard sr.readChunk()
          else: check sr.readChunk() == ""
          check not alive
          api.close()

    test "drain should go on without the reference of the caller (#559)":
      for origin in origins:
        checkpoint origin
        let api = newApi()
        var sr = api.stream(GET, origin & "/slow")
        var got = ""
        sr.drain(proc(data: string) =
          {.cast(gcsafe), cast(raises: [CatchableError]).}:
            got.add data
            if got == "one":
              sr = nil
              discard ask(origin, "/go"))
        check got == "onetwo"
        api.close()

  when streamedBackend != "sync":
    test "others should get a turn while a body is decoded (#553)":
      scenario:
        for origin in origins:
          checkpoint origin
          let api = newApi()
          var turns = 0
          var over = false
          proc ticker() {.async.} =
            while not over:
              await sleepAsync(ms(1))
              inc turns
          let ticking = ticker()
          let sr = await api.stream(GET, origin & "/huge")
          discard await sr.readChunk()
          turns = 0
          while turns == 0 and (await sr.readChunk()).len > 0: discard
          check turns > 0
          await sr.close()
          var first = true
          let sink = sinkOf(proc(data: string): bool =
            if first: turns = 0
            first = false
            turns == 0)
          discard await api.get(origin & "/huge", sink = sink)
          check turns > 0
          over = true
          await ticking
          await api.close()

    test "a handle that is closed between two steps of decoding (#558)":
      scenario:
        for origin in origins:
          checkpoint origin
          let api = newApi()
          let sr = await api.stream(GET, origin & "/huge")
          discard await sr.readChunk()
          var pending = sr.readChunk()
          while pending.finished:               # until it gives others a turn
            if (await pending).len == 0: break
            pending = sr.readChunk()
          await sr.close()
          var got = "a piece"
          try: discard await pending
          except CatchableError as e: got = $e.name
          check got == "IOError"
          await api.close()

    test "a second readChunk while one is pending should raise, not take its place (#564)":
      scenario:
        for origin in origins:
          checkpoint origin
          let api = newApi()
          let sr = await api.stream(GET, origin & "/slow")
          check (await sr.readChunk()) == "one"
          let pending = sr.readChunk()
          expect IOError: discard await sr.readChunk()
          discard ask(origin, "/go")
          check (await pending) == "two"
          check (await sr.readChunk()) == ""
          await api.close()

    test "a readChunk while the sink of a drain is at work should raise (#564)":
      scenario:
        for origin in origins:
          checkpoint origin
          let api = newApi()
          let sr = await api.stream(GET, origin & "/slow")
          var got = ""
          let atWork = newFuture[void]("the sink")
          let pouring = sr.drain(proc(data: string): Future[void] {.async.} =
            {.cast(gcsafe).}: got.add data
            await atWork)
          while got.len == 0: await sleepAsync(ms(1))
          discard ask(origin, "/go")
          expect IOError: discard await sr.readChunk()
          atWork.complete()
          await pouring
          check got == "onetwo"
          await api.close()

    test "what ends an event stream should wake a next that waits to reconnect (#557)":
      scenario:
        for origin in origins:
          for (way, path) in {"close": "/events", "cancel": "/events",
                              "client.close": "/events", "close": "/events-silent",
                              "cancel": "/events-silent", "client.close": "/events-silent"}:
            checkpoint origin & path & " " & way
            let api = newApi()
            let token = newCancelToken()
            discard ask(origin, "/reset")
            let s = await api.sse(origin & path, cancel = token, minRetryMs = 1,
                                  retryMs = (if path == "/events": 20_000 else: 1))
            check (await s.next()).isSome
            let pending = s.next()
            if path == "/events": await sleepAsync(ms(50))
            else:                                   # until the origin has the request
              while ask(origin, "/count") != "2": await sleepAsync(ms(1))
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

    test "closing the client should end an event stream that waits for its next event (#663)":
      scenario:
        for origin in origins:
          for reconnect in [true, false]:
            for limited in [true, false]:
              checkpoint origin & " " & $reconnect & " " & $limited
              let api = newApi()
              let s = await api.sse(origin & "/events-held", reconnect = reconnect,
                                    idleTimeoutMs = (if limited: 20_000 else: 0),
                                    retryMs = 1, minRetryMs = 1)
              check (await s.next()).get.data == "one"
              let pending = s.next()
              await sleepAsync(ms(5))
              check not pending.finished
              await api.close()
              var got = "nothing"
              try:
                if await pending.withTimeout(ms(5_000)):
                  got = if (await pending).isNone: "none" else: "an event"
              except CatchableError as e: got = $e.name
              check got == "none"
              check (await s.next()).isNone
              await s.close()

    test "closing the client should end the open of an event stream (#663)":
      scenario:
        for origin in origins:
          checkpoint origin
          let api = newApi()
          discard ask(origin, "/reset")
          let opening = api.sse(origin & "/silent", idleTimeoutMs = 0)
          while ask(origin, "/count") != "1": await sleepAsync(ms(1))
          check not opening.finished
          await api.close()
          var got = "nothing"
          try:
            if await opening.withTimeout(ms(5_000)): discard await opening
          except CatchableError as e: got = $e.name
          check got == "ClientClosedError"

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

  test "an event stream should end with its client (#663)":
    scenario:
      for origin in origins:
        for (path, reconnect) in {"/events": true, "/events-held": true,
                                  "/events-held": false}:
          checkpoint origin & path & " " & $reconnect
          let api = newApi()
          let s = await api.sse(origin & path, reconnect = reconnect, retryMs = 1,
                                minRetryMs = 1, idleTimeoutMs = 5_000)
          check (await s.next()).get.data == "one"
          await api.close()
          check (await s.next()).isNone
          await s.close()

  test "a Last-Event-ID should have no blanks at its ends (#664)":
    # h2 and h3 refuse a request with them, so that no reconnect would ever succeed.
    scenario:
      for origin in origins:
        checkpoint origin
        let api = newApi()
        for (path, id, sent) in [("/events-padded", " 7 \t", "[7]"),
                                 ("/events-blank", " \t", "[none]")]:
          let s = await api.sse(origin & path, retryMs = 1, minRetryMs = 1)
          let first = (await s.next()).get
          check first.data == "[none]"
          check first.id == id                         # the caller sees it as it came
          check (await s.next()).get.data == sent
          await s.close()
        await api.close()

  test "an event stream whose open gets no answer should be a timeout (#666)":
    scenario:
      for origin in origins:
        checkpoint origin
        let api = newApi()
        expect TimeoutError:         # (time enough for the handshake of h3)
          discard await api.sse(origin & "/silent", idleTimeoutMs = 4 * shortMs)
        await api.close()

  test "only an event stream should be taken for one":
    scenario:
      for origin in origins:
        checkpoint origin
        let api = newApi()
        expect IOError: discard await api.sse(origin & "/events-not")
        await api.close()

  when streamedBackend != "chronos" and not compileOption("panics"):
    # (chronos lets a Defect end the program)
    test "a Defect of a callback should reach the caller and end the exchange (#672, #677)":
      for origin in origins:
        for place in ["sink", "mw", "body", "stream", "read", "trailers", "each"]:
          checkpoint origin & " " & place
          scenario:
            let api = newApi(total = 5_000)
            var got, seen = ""
            var sr: StreamResponse
            let before = getCurrentException()
            var pulls = 0
            proc bug(): string = raise newException(FieldDefect, "a bug")
            proc chunk(): string =
              inc pulls
              if place == "trailers": return (if pulls == 1: "x" else: "")
              if place != "read" and pulls == 2 or got.len > 0: bug() else: "x"
            # (With a pause, or it fills the window before the answer.)
            when streamedBackend == "sync":
              let producer = producerOf(proc(): string = (os.sleep(1); chunk()))
            else:
              let producer: AsyncBodyProducer = proc(): Future[string] {.async.} =
                await sleepAsync(1)
                return chunk()
            let trailers: TrailerProducer = proc(): Headers {.raises: [].} =
              if place == "trailers": discard bug()
            let failing = sinkOf(proc(data: string): bool = bug().len == 0)
            var rounds = 0
            when streamedBackend == "sync":
              proc stubborn(ctx: NaviContext) =
                while rounds < 3:
                  inc rounds
                  try: ctx.next()
                  except CatchableError: discard
            else:
              proc stubborn(ctx: NaviContext) {.async.} =
                while rounds < 3:
                  inc rounds
                  try: await ctx.next()
                  except CatchableError: discard
            try:
              case place
              of "sink": discard await api.get(origin & "/", sink = failing)
              of "mw":                      # which is given no chance to try again
                api.config.middleware = @[NaviMiddleware(stubborn)]
                discard await api.get(origin & "/", sink = failing)
              of "body": discard await api.post(origin & "/silent", body = producer)
              of "each":
                let sr = await api.stream(GET, origin & "/")
                sr.each(piece): discard bug()
              else:
                let path = if place == "read": "/slow" else: "/silent"
                sr = await api.stream(POST, origin & path, body = producer,
                                      trailersAtEnd = trailers)
                for i in 1 .. 2: got.add await sr.readChunk()
            except FieldDefect as e: seen = e.msg
            except CatchableError as e: seen = $e.name
            check getCurrentException() == before      # (a cycle would never go away)
            check seen.startsWith("a bug")       # asyncdispatch adds a trace
            check rounds == (if place == "mw": 1 else: 0)
            if place == "read":                  # the handle remembers, but not as a Defect
              try: got.add await sr.readChunk()
              except IOError as e: check "a bug" in e.msg
            check got == (if place == "read": "one" else: "")
            discard ask(origin, "/go")           # for a "/slow" that nobody reads
            check api.outcome(origin & "/", buffered) == "200 ok"
            await api.close()
      if h3Origin.len == 0:                      # that one is another process
        for _ in 1 .. 500:
          if connected.load == 0: break
          os.sleep(10)
        check connected.load == 0

  test "a 204 should end an event stream for good (#564)":
    scenario:
      for origin in origins:
        checkpoint origin
        discard ask(origin, "/reset")
        let api = newApi()
        let s = await api.sse(origin & "/events-once", retryMs = 1, minRetryMs = 1)
        let ev = await s.next()
        check ev.isSome and ev.get.data == "last"
        check (await s.next()).isNone
        check (await s.next()).isNone
        check ask(origin, "/count") == "2"
        await s.close()
        await api.close()

  test "each should evaluate its stream once (#564)":
    scenario:
      for origin in origins:
        checkpoint origin
        discard ask(origin, "/reset")
        let api = newApi()
        let s = await api.sse(origin & "/events-once", retryMs = 1, minRetryMs = 1)
        var evaluated = 0
        var got = ""
        (inc evaluated; s).each(ev):
          got.add ev.data
          if got.len > 8: break
        check got == "last"
        check evaluated == 1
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
