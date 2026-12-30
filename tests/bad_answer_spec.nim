## Shared spec for http/1.1 answers that go wrong, on every native client. Each includer
## imports its client and defines `badBackend` and `scenario` (see test_bad_answer.nim),
## then `include`s this. Not named `t*`, so the runner does not compile it alone.
import std/[atomics, strutils]
from std/os import nil
import navi/backend/api

proc badAnswerSpec(name, base: string) =
  proc newApi(retries = 0): Navi =
    var cfg = initNaviConfig()
    cfg.tls.insecureSkipVerify = true
    cfg.http = {H1}
    cfg.prefixUrl = base
    cfg.retry.limit = retries
    cfg.timeouts.total = 10_000
    newNavi(cfg)

  suite "bad http/1.1 answers (" & badBackend & ", " & name & ")":
    for path in ["/endless", "/huge"]:
      test "maxResponseBytes should end the request at once, without a retry (#516): " & path:
        # The server never ends the body: without the cap only the timeout does.
        scenario:
          let api = newApi(retries = 2)
          api.config.maxResponseBytes = 100_000
          let before = requests.load
          expect ResponseTooLargeError: discard await api.get(path)
          check requests.load == before + 1
          await api.close()

    for path in ["/interim", "/head", "/body"]:
      test "a request should not be sent again once its response has begun (#526): " & path:
        # On a pooled connection, where one that breaks off before is sent again.
        for streamed in [false, true]:
          scenario:
            let api = newApi()
            check (await api.get(path)).body.endsWith(" " & path)
            let before = requests.load
            var error: ref CatchableError
            try:
              if streamed:
                let sr = await api.stream(GET, path)
                while (await sr.readChunk()).len > 0: discard
              else: discard await api.get(path)
            except CatchableError as e: error = e
            check error of IOError
            check not (error of KeepAliveRaceError)
            check requests.load == before + 1
            check (await api.get("/ok")).status == 200
            await api.close()

    test "a body that only the close ends should not end with a reset (#522)":
      for streamed in [false, true]:
        scenario:
          let api = newApi()
          var got = ""
          template read(path: string) =
            if streamed:
              let sr = await api.stream(GET, path)
              while (got = await sr.readChunk(); got.len > 0): check got == "some"
            else: check (await api.get(path)).body == "some"
          read("/close")
          expect IOError: read("/reset")
          await api.close()

    test "a reset during the upload should not end a body either (#522)":
      # The write that fails takes the error with it, and the read after it saw a plain end.
      let body = 'x'.repeat(3_000_000)
      scenario:
        let api = newApi()
        expect IOError: discard await api.post("/reset-early", body = body)
        when defined(linux):       # elsewhere the end is lost in the reset that follows it
          if base.startsWith("http:"):
            check (await api.post("/end-early", body = body)).body == "some"
        await api.close()

    test "a malformed answer to an Expect should raise its error (#521)":
      # The async clients went on reading after it, without end.
      scenario:
        let api = newApi()
        api.config.expectContinueMs = 5000
        check (await api.get("/garbage")).status == 200
        expect ValueError: discard await api.post("/garbage", body = "x")
        await api.close()

    test "a final answer to an Expect that comes in two reads should keep the body back":
      scenario:
        let api = newApi()
        api.config.expectContinueMs = 5000
        api.config.throwHttpErrors = false
        refusedBytes.store(0)
        let r = await api.post("/refuse", body = "abc")
        check (r.status, r.body) == (413, "no")
        await api.close()
        check refusedBytes.load == 0

    when badBackend == "sync":
      test "parallel() should not ask again for what is over maxResponseBytes (#516)":
        let api = newApi(retries = 2)
        api.config.maxResponseBytes = 100_000
        let before = requests.load
        expect ResponseTooLargeError: discard api.parallel(["/huge"])
        check requests.load == before + 1
        api.close()

    test "a bounded read should see a reset like any other (#522)":
      scenario:
        let url = parseUrl(base)
        for path in ["/close", "/reset"]:
          var cfg: TlsConfig
          cfg.insecureSkipVerify = true
          let conn = await be.connect("127.0.0.1", url.port, url.isTls, cfg, ProxyTarget())
          await be.sendAll(conn, "GET " & path & " HTTP/1.1\r\n\r\n")
          var got = ""
          while true:
            when badBackend == "sync":
              let (blocked, data) = be.tryRecv(conn)
              if blocked: (os.sleep(5); continue)
            else:
              let (late, data) = await be.recvWithin(conn, 5000)
              check not late
            if data.len == 0: break
            got.add data
          check got.endsWith("some")
          check be.closedCleanly(conn) == (path == "/close")
          await be.close(conn)

    test "a request that timed out on a pooled connection should not be sent again (#561)":
      for streamed in [false, true]:
        scenario:
          let api = newApi()
          api.config.timeouts.read = 300
          check (await api.get("/stall")).status == 200
          let before = requests.load
          expect TimeoutError:
            if streamed: discard await api.stream(GET, "/stall")
            else: discard await api.get("/stall")
          check requests.load == before + 1
          await api.close()

    for path in ["/first", "/drop"]:
      test "a request should be sent again when its pooled connection ends before a response: " & path:
        # Over TLS with a close_notify, and without one (#524).
        scenario:
          let api = newApi()
          let first = (await api.get(path)).body
          check (await api.get(path)).body notin ["", first]
          let key = initHeaders({"idempotency-key": "k"})
          check (await api.post(path, body = "x", headers = key)).status == 200
          api.config.retry.noReplay = true
          expect KeepAliveRaceError: discard await api.post(path, body = "x", headers = key)
          await api.close()

badAnswerSpec("cleartext", startOrigin(tls = false))
when defined(ssl): badAnswerSpec("TLS", startOrigin(tls = true))
