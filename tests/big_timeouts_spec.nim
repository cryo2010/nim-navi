## Shared spec: a timeout too long to compute with, or a negative one, is no limit, and no
## error. Instantiated
## by test_big_timeouts.nim, test_big_timeouts_async.nim and test_big_timeouts_chronos.nim,
## which import their client and define `bigBackend` and the shim `scenario`.
let origins = [("HTTP/1.1", startOrigin(tls = false).url("")),
               ("HTTP/2", startOrigin(tls = true).url(""))]
let hops = startHops()

suite "timeouts out of range (" & bigBackend & ")":
  for ms in [high(int), high(int) div 1000, high(int) div 1_000_000, high(int32).int + 1,
             low(int), low(int) div 1_000_000, -1]:
    test "requests, streams, SSE and WebSockets work with " & $ms & " ms":
      scenario:
        for (version, base) in origins:
          checkpoint version
          var cfg = initNaviConfig()
          cfg.tls.insecureSkipVerify = true
          cfg.timeouts.total = ms
          cfg.timeouts.connect = ms
          cfg.timeouts.read = ms
          cfg.timeouts.attempt = ms
          cfg.timeouts.h2KeepAlive = ms
          cfg.expectContinueMs = min(ms, 0)      # (the origin sends no 100)
          cfg.idleConnTimeout = ms
          cfg.retry.limit = 1
          let api = newNavi(cfg)
          for i in 0 .. 1:                     # a new connection, and one from the pool
            let r = await api.get(base & "/outcome/none")
            check r.status == 200 and r.httpVersion == version
            let sr = await api.stream(POST, base & "/sink/big" & $ms & $i, body = "abc")
            var got = ""
            while true:
              let c = await sr.readChunk()
              if c.len == 0: break
              got.add c
            check got == "3"
          let events = await api.sse(hops & "/events", idleTimeoutMs = ms, retryMs = ms,
                                     minRetryMs = ms, maxRetryMs = ms, reconnect = false)
          check (await events.next()).get.data == "1"
          await events.close()
          await api.close()
        var th: Thread[WsSrv]
        var port: int
        startWsEcho(th, port)
        var cfg = initNaviConfig()
        cfg.timeouts.total = ms
        cfg.timeouts.read = ms
        let api = newNavi(cfg)
        let ws = await api.websocket("ws://127.0.0.1:" & $port & "/", keepAlive = ms)
        await ws.send("hi")
        check (await ws.receive()).data == "hi"
        await ws.close()
        await api.close()
        joinThread(th)
