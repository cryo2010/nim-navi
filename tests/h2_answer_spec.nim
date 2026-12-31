## Shared spec: h2 responses that are malformed or contradict themselves, on every native
## client. Instantiated by test_h2_answer.nim, test_h2_answer_async.nim and
## test_h2_answer_chronos.nim, which import their client and define `answerBackend` and the
## shim `scenario`.
from std/os import nil
let answers = startAnswers()

proc newApi(): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.http = {H2}
  cfg.timeouts.total = 10_000
  newNavi(cfg)

template outcome(api: Navi, path: string, streamed: bool): string =
  ## Status and body of a POST, or the name of its error.
  block:
    var got = ""
    try:
      if streamed:
        let sr = await api.stream(POST, answers & path, body = "x")
        got = $sr.status & " "
        try:
          while true:
            let c = await sr.readChunk()
            if c.len == 0: break
            got.add c
        except CatchableError as e: got = "body: " & $e.name
        await sr.close()
      else:
        let r = await api.post(answers & path, "x")
        got = $r.status & " " & r.body
    except CatchableError as e: got = $e.name
    got

suite "h2 answers (" & answerBackend & ")":
  test "a malformed response is an error, and the request is not sent again":
    scenario:
      for path in ["/data-first", "/data-1xx", "/two-lengths", "/two-status", "/newline"]:
        for streamed in [false, true]:
          checkpoint path & ", streamed: " & $streamed
          requests.store(0)
          let api = newApi()
          check api.outcome(path, streamed) == "IOError"
          check requests.load == 1
          check api.outcome("/ok", streamed) == "200 fine"    # only the stream is gone
          await api.close()

  test "a header section over a limit costs its own stream only (#620)":
    scenario:
      for path in ["/big-head", "/bomb", "/big-trailers", "/big-103"]:
        for streamed in [false, true]:
          checkpoint path & ", streamed: " & $streamed
          let api = newApi()
          connections.store(0)
          check api.outcome("/ok", streamed) == "200 fine"
          when answerBackend != "sync":
            let other = await api.stream(GET, answers & "/begun")
          requests.store(0)
          check api.outcome(path, streamed) ==
            (if path == "/big-trailers" and streamed: "body: " else: "") & "HeaderTooLargeError"
          check requests.load == 1
          when answerBackend != "sync":          # the other one is not touched
            let gone = await api.stream(GET, answers & "/open")
            await gone.close()                   # brings the rest of it
            var rest = ""
            while (let c = await other.readChunk(); c.len > 0): rest.add c
            check rest == "fine"
            check connections.load == 1
          check api.outcome("/ok", streamed) == "200 fine"
          await api.close()

  test "a server that stays silent for timeouts.read is a TimeoutError, and not asked again (#619)":
    scenario:
      let api = newApi()
      api.config.retry.limit = 0
      api.config.timeouts.read = 300
      for path in ["/silent", "/open"]:          # before the answer, and in the middle of it
        for streamed in [false, true]:
          for verb in [GET, POST]:
            checkpoint path & ", streamed: " & $streamed & " " & $verb
            check api.outcome("/ok", streamed) == "200 fine"     # a connection in use
            requests.store(0)
            var got = ""
            try:
              if streamed:
                let sr = await api.stream(verb, answers & path)
                try:
                  while (await sr.readChunk()).len > 0: discard
                finally: await sr.close()
              else: discard await api.request(verb, answers & path)
            except TimeoutError as e: got = e.msg
            check "read timed out" in got
            check requests.load == 1
      requests.store(0)
      api.config.retry.limit = 1
      api.config.retry.maxDelay = 1
      expect TimeoutError: discard await api.get(answers & "/silent")
      check requests.load == 2                   # `limit` is what allows another attempt
      await api.close()

  test "a WebSocket send that the peer stalls for timeouts.read is a TimeoutError (#619)":
    scenario:
      let api = newApi()
      api.config.timeouts.read = 300
      let ws = await api.websocket(answers.replace("https", "wss") & "/deaf-ws")
      expect TimeoutError: await ws.send('x'.repeat(200_000))
      await ws.close()
      await api.close()

  when answerBackend != "sync":           # which closes a connection that it gives up on
    test "a request that joined a silent connection late goes on over a new one (#619)":
      scenario:
        let api = newApi()
        api.config.retry.limit = 0
        api.config.timeouts.read = 1500
        connections.store(0)
        let first = api.post(answers & "/silent", "x")
        await napMs(900)
        let late = api.get(answers & "/stuck")               # it has not waited for 1500 ms
        expect TimeoutError: discard await first
        check (await late).body == "fine"
        check connections.load == 2
        await api.close()

    test "a silent connection gets no more requests, even if each gives up before timeouts.read":
      scenario:
        for cancels in [false, true]:
          checkpoint "cancels: " & $cancels
          let api = newApi()
          api.config.retry.limit = 0
          api.config.timeouts.read = 400
          check api.outcome("/ok", streamed = false) == "200 fine"
          if not cancels: api.config.timeouts.total = 150
          connections.store(0)
          for _ in 1 .. 40:
            let token = newCancelToken()
            let asked = api.post(answers & "/silent", "x", cancel = token)
            if cancels:
              await napMs(150)
              token.cancel()
            try: discard await asked
            except TimeoutError, RequestCancelledError: discard
            if connections.load > 0: break
          check connections.load == 1
          await api.close()

  test "timeouts.read does not run while nobody waits for the server":
    scenario:
      let api = newApi()
      api.config.timeouts.read = 500
      let ws = await api.websocket(answers.replace("https", "wss") & "/echo-ws")
      connections.store(0)
      let sr = await api.stream(GET, answers & "/begun")
      await napMs(1200)
      when answerBackend != "sync":              # the same connection, and all its time
        check (await api.get(answers & "/ok")).body == "fine"
        check connections.load == 1
        check (await sr.readChunk()) == "fi"
      await sr.close()
      await ws.send("still here")
      check (await ws.receive()).data == "still here"
      await ws.close()
      await api.close()

  test "a WebSocket waits while the server allows no stream (#621)":
    scenario:
      noSlots.store(true)
      early.store(0)
      let ws = newApi()
      let tunnel = await ws.websocket(answers.replace("https", "wss") & "/echo-ws")
      await tunnel.send("now")
      check (await tunnel.receive()).data == "now"
      await tunnel.close()
      await ws.close()
      noSlots.store(false)
      check early.load == 0

  test "a WebSocket that the server refuses is an UnprocessedError (#622)":
    scenario:
      for path in ["/refused", "/dropped-first"]:
        connections.store(0)
        let api = newApi()
        expect UnprocessedError:
          discard await api.websocket(answers.replace("https", "wss") & path)
        await api.close()

  test "content where there can be none is ignored, and the connection stays (#529)":
    scenario:
      for path in ["/204", "/304", "/204-on"]:             # the last one does not end it
        for streamed in [false, true]:
          checkpoint path & ", streamed: " & $streamed
          let api = newApi()
          api.config.throwHttpErrors = false
          connections.store(0)
          check api.outcome(path, streamed) == path[1 .. 3] & " "
          check api.outcome("/ok", streamed) == "200 fine"
          check (await api.head(answers & "/ok")).body == ""
          check connections.load == 1
          await api.close()

  test "a request whose answer had begun is not sent again, whatever the server says":
    scenario:
      for path in ["/refused-103", "/refused-200", "/goaway-200", "/short"]:
        for streamed in [false, true]:
          checkpoint path & ", streamed: " & $streamed
          let api = newApi()
          check api.outcome("/ok", streamed) == "200 fine"    # on a connection in use a
          requests.store(0)                                  # retry needs no permission
          let got = api.outcome(path, streamed)
          check got in (if streamed and path != "/refused-103": @["IOError", "body: IOError"]
                        else: @["IOError"])
          check requests.load == 1
          await api.close()

  test "one that was refused before that is":
    scenario:
      for streamed in [false, true]:
        let api = newApi()
        check api.outcome("/ok", streamed) == "200 fine"
        requests.store(0)
        check api.outcome("/refused-once", streamed) == "200 fine"
        check requests.load == 2
        await api.close()

  test "so is one that was refused on the connection it opened, twice at most (#624)":
    scenario:
      for streamed in [false, true]:
        for (path, noReplay, want, sent) in [
            ("/refused-once", false, "200 fine", 2), ("/dropped-first", false, "200 fine", 2),
            ("/refused", false, "UnprocessedError", 3),
            ("/refused", true, "UnprocessedError", 1),
            ("/dropped-first", true, "UnprocessedError", 1)]:
          checkpoint path & ", streamed: " & $streamed & ", noReplay: " & $noReplay
          let api = newApi()
          api.config.retry.limit = 0
          api.config.retry.noReplay = noReplay
          connections.store(0)
          requests.store(0)
          check api.outcome(path, streamed) == want
          check requests.load == sent
          await api.close()

  when answerBackend == "sync":
    test "parallel() goes on after a connection that took nothing, twice at most (#624)":
      let api = newApi()
      api.config.retry.limit = 0
      connections.store(0)
      let all = api.parallel([answers & "/dropped-first", answers & "/ok", answers & "/dropped-first"])
      for r in all: check r.body == "fine"
      requests.store(0)
      expect UnprocessedError: discard api.parallel([answers & "/refused"])
      check requests.load == 3
      api.config.retry.noReplay = true
      requests.store(0)
      expect UnprocessedError: discard api.parallel([answers & "/refused"])
      check requests.load == 1
      api.close()

  when answerBackend != "sync":
    test "those who share a connect that fails each get an error of their own (#618)":
      # With one for all every `raise` adds to its trace, through which the next has to go.
      scenario:
        let api = newApi()
        api.config.retry.limit = 0
        api.config.timeouts.connect = 100
        var asked: seq[Future[Response]]
        for _ in 1 .. 40: asked.add api.get(away)
        var errors: seq[ref TimeoutError]
        for r in asked:
          try: discard await r
          except TimeoutError as e:
            let own = e notin errors
            check own
            errors.add e
        check errors.len == 40
        check errors[^1].getStackTraceEntries.len <= errors[0].getStackTraceEntries.len + 20
        await api.close()

  when answerBackend != "sync":           # which has one request on a connection
    test "after timeouts.attempt all share one new connection, the others finish (#528)":
      scenario:
        connections.store(0)
        let api = newApi()
        check api.outcome("/ok", false) == "200 fine"
        let other = await api.stream(GET, answers & "/begun")
        api.config.timeouts.attempt = 400
        var asked: seq[Future[Response]]
        for _ in 1 .. 3: asked.add api.get(answers & "/stuck")
        for r in asked: check (await r).body == "fine"
        check connections.load == 2
        var rest = ""
        while (let c = await other.readChunk(); c.len > 0): rest.add c
        check rest == "fine"
        await api.close()

    test "a timeout that says nothing about the connection should leave it in use (#528)":
      proc slow(): string =
        os.sleep(300)
        ""
      for why in ["total", "a producer", "another hop"]:
        checkpoint why
        scenario:
          connections.store(0)
          let api = newApi()
          api.config.retry.limit = 0
          check api.outcome("/ok", false) == "200 fine"
          if why == "total": api.config.timeouts.total = 200
          else: api.config.timeouts.attempt = 200
          expect TimeoutError:
            case why
            of "total": discard await api.get(answers & "/stuck")
            of "a producer": discard await api.post(answers & "/ok", body = BodyProducer(slow))
            else: discard await api.get(answers & "/away")
          api.config.timeouts.total = 10_000
          api.config.timeouts.attempt = 0
          check api.outcome("/ok", false) == "200 fine"
          check connections.load == 1
          await api.close()

    test "a connection that the server retires should not be written to any more":
      # Nim keeps the memory of an error that is raised in an async proc: up to 2 KB for
      # each such connection.
      var raised {.threadvar.}: int
      scenario:
        let api = newApi()
        raised = 0
        globalRaiseHook = proc(e: ref Exception): bool = (inc raised; true)
        for _ in 1 .. 20: check api.outcome("/last", false) == "200 fine"
        globalRaiseHook = nil
        check raised < 10
        await api.close()

  test "a complete response is returned, whatever comes after it in the same read":
    scenario:
      for path in ["/then-error", "/then-goaway", "/late-headers", "/then-window",
                   "/then-overflow"]:
        for streamed in [false, true]:
          checkpoint path & ", streamed: " & $streamed
          requests.store(0)
          let api = newApi()
          check api.outcome(path, streamed) == "200 fine"
          check api.outcome("/ok", streamed) == "200 fine"
          check requests.load == 2
          await api.close()

  test "what arrives in the same read as a reset is handed out first":
    scenario:
      for i in 0 ..< 5:
        let api = newApi()
        let sr = await api.stream(GET, answers & "/reset")
        check sr.status == 200
        check (await sr.readChunk()) == "fi"
        expect IOError: discard await sr.readChunk()
        let events = await api.sse(answers & "/reset-event")
        let event = await events.next()
        check event.isSome and event.get.data == "one"
        await events.close()
        let ws = await api.websocket(answers.replace("https", "wss") & "/reset-ws")
        check (await ws.receive()).data == "hi"
        await ws.close()
        check (await api.get(answers & "/ok")).body == "fine"
        await api.close()

  test "so is the head, if there is nothing else":
    scenario:
      let api = newApi()
      let sr = await api.stream(GET, answers & "/reset-head")
      check sr.status == 200
      expect IOError: discard await sr.readChunk()
      let ws = await api.websocket(answers.replace("https", "wss") & "/reset-head")
      try: check (await ws.receive()).kind == wmClose
      except IOError: discard
      await api.close()

  test "of a response over maxResponseBytes nothing is":
    scenario:
      let api = newApi()
      api.config.maxResponseBytes = 1
      check api.outcome("/reset", streamed = true) ==
        (if answerBackend == "sync": "body: " else: "") & "ResponseTooLargeError"
      await api.close()
