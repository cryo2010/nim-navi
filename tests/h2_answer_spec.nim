## Shared spec: h2 responses that are malformed or contradict themselves, on every native
## client. Instantiated by test_h2_answer.nim, test_h2_answer_async.nim and
## test_h2_answer_chronos.nim, which import their client and define `answerBackend` and the
## shim `scenario`.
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

  test "a complete response is returned, whatever comes after it in the same read":
    scenario:
      for path in ["/then-error", "/then-goaway", "/late-headers"]:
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
