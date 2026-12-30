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
