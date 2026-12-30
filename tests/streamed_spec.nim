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
