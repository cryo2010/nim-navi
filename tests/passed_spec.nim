## Shared spec: the body of a response that another request follows, which nobody gets to
## see, does not hold the request (#631). Instantiated by test_passed.nim,
## test_passed_async.nim and test_passed_chronos.nim, which import their client and define
## `passedBackend` and the shims `scenario` and `noSink`.
let passing = startPassing()

proc newApi(version: HttpVersion, totalMs = 8_000): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.http = {version}
  cfg.throwHttpErrors = false
  cfg.timeouts.total = totalMs             # long enough for all but a server that hangs
  cfg.retry.maxDelay = 1
  cfg.auth = digestAuth("u", "p")
  forget()
  newNavi(cfg)

template outcome(api: Navi, path: string): string =
  block:
    var got = ""
    try:
      let r = await api.get(passing & path)
      got = $r.status & " " & r.body & (if r.bodyTruncated: " cut" else: "")
    except CatchableError as e: got = $e.name
    got

suite "bodies of responses that are not the last (" & passedBackend & ")":
  for version in [H1, H2]:
    test "one that does not end does not hold the request, " & $version:
      scenario:
        for how in ["hang", "flood", "long"]:
          for status in [302, 401, 503]:
            let path = "/" & how & "/" & $status
            checkpoint path
            let api = newApi(version)
            connections.store(0)
            resets.store(0)
            check api.outcome(path) == "200 fine"
            if version == H1: check connections.load == 2
            # (The sync client may close one on which more of the flood arrives.)
            elif passedBackend != "sync" or how != "flood":
              check api.outcome("/ok") == "200 fine"      # (behind the reset)
              check resets.load == 1
              check connections.load == 1
            await api.close()

    test "nor with a sink, " & $version:
      scenario:
        for status in [302, 401, 503]:
          let path = "/hang/" & $status
          checkpoint path
          let api = newApi(version)
          let r = await api.request(GET, passing & path, initHeaders(), "", noSink)
          check r.status == 200
          await api.close()

    test "one is not decoded, whether a sink waits for the last or not (#662), " & $version:
      # A few bytes could take any amount of memory, and fail the request with a body that
      # the caller never asked for.
      scenario:
        let api = newApi(version)
        api.config.maxResponseBytes = 1000
        connections.store(0)
        for how in ["bomb", "broken"]:
          for status in [302, 401, 503]:
            let path = "/" & how & "/" & $status
            checkpoint path
            forget()
            check api.outcome(path) == "200 fine"
            forget()
            var got = ""
            try:
              let r = await api.request(GET, passing & path, sink = noSink)
              got = $r.status
            except CatchableError as e: got = $e.name
            check got == "200"
        check connections.load == 1            # they were read to their end
        await api.close()

    test "one that ends soon leaves the connection as it is, " & $version:
      scenario:
        let api = newApi(version)
        connections.store(0)
        resets.store(0)
        for status in [302, 401, 503]:
          checkpoint $status
          check api.outcome("/small/" & $status) == "200 fine"
        check connections.load == 1
        check resets.load == 0
        await api.close()

    test "a body that somebody gets is waited for, " & $version:
      scenario:
        let api = newApi(version)
        api.config.maxRedirects = 0
        check api.outcome("/slow/302") == "302 body"
        api.config.auth = Auth()
        check api.outcome("/slow/401") == "401 body"
        api.config.retry.maxDelay = 60_000             # no time for that
        check api.outcome("/slow/503/late") == "503 body"
        forget()
        api.config.retry.limit = 0
        check api.outcome("/slow/503") == "503 body"
        await api.close()

    test "a redirect in the middle of an upload is followed at once, " & $version:
      scenario:
        let api = newApi(version)
        var pulls = 0
        proc endless(): string =
          inc pulls
          if pulls < 100_000: "more" else: ""
        let r = await api.request(POST, passing & "/hang/303", body = BodyProducer(endless))
        check r.status == 200 and r.body == "fine"
        check pulls < 100_000
        await api.close()
