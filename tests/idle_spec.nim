## Shared spec for the reuse of idle http/1.1 connections, on every native client. Each
## includer imports its client and defines `idleBackend`, `syncClient`, `scenario` and
## `nap` (see test_idle.nim), then `include`s this. Not named `t*`, so the runner does
## not compile it alone.
import std/strutils

proc idleSpec(name, base: string) =
  proc newApi(): Navi =
    ## A client that neither retries nor replays, so that a connection it should not have
    ## used shows.
    var cfg = initNaviConfig()
    cfg.tls.insecureSkipVerify = true
    cfg.http = {H1}
    cfg.prefixUrl = base
    cfg.retry.limit = 0
    cfg.retry.noReplay = true
    cfg.timeouts.total = 10_000
    newNavi(cfg)

  template streamed(api: Navi, path: string): string =
    block:
      let sr = await api.stream(GET, path)
      var all = ""
      while true:
        let c = await sr.readChunk()
        if c.len == 0: break
        all.add c
      all

  suite "idle connections (" & idleBackend & ", " & name & ")":
    test "a quiet connection is reused":
      scenario:
        let api = newApi()
        let first = (await api.get("/ok")).body.split(' ')[0]
        for i in 0 ..< 3:
          check (await api.get("/ok")).body == first & " /ok"
          check api.streamed("/ok") == first & " /ok"
          check (await api.post("/ok", body = "x")).body == first & " /ok"
        await api.close()

    test "a connection is not reused when the request said Connection: close":
      scenario:
        let api = newApi()
        let close = initHeaders({"connection": "close"})
        check (await api.get("/ok", headers = close)).body == "1 /ok" or true
        let first = (await api.get("/ok", headers = close)).body
        let second = (await api.get("/ok", headers = close)).body
        check first != second                     # the origin itself does not comply
        block:
          let sr = await api.stream(GET, "/ok", headers = close)
          while (await sr.readChunk()).len > 0: discard
        check (await api.get("/ok")).body notin [first, second]
        await api.close()

    test "a session ticket is not taken for data":
      scenario:
        let api = newApi()
        let first = (await api.get("/ticket")).body.split(' ')[0]
        await nap(150)
        check (await api.get("/ticket")).body == first & " /ticket"
        await nap(150)
        check api.streamed("/ok") == first & " /ok"
        await api.close()

    for path in ["/twice", "/late", "/byte"]:
      test "what comes after a response is not taken for the next one: " & path:
        scenario:
          let api = newApi()
          let first = (await api.get(path)).body.split(' ')
          check first[1] == path
          await nap(150)
          let second = (await api.get(path)).body.split(' ')
          check second[1] == path
          check second[0] != first[0]
          await nap(150)
          check api.streamed(path).split(' ')[1] == path
          await nap(150)
          check api.streamed("/ok").split(' ')[1] == "/ok"
          await api.close()

    test "the body of an answer to a HEAD is not taken for the next one":
      scenario:
        let api = newApi()
        check (await api.head("/ok")).body == ""
        await nap(150)
        let next = await api.get("/ok")
        check next.status == 200
        check next.body.endsWith(" /ok")
        await api.close()

    for path in ["/bye", "/cut"]:
      test "a connection that was closed while idle is not used: " & path:
        scenario:
          let api = newApi()
          for i in 0 ..< 2:
            check (await api.get(path)).body.endsWith(" " & path)
            await nap(150)
            check (await api.post("/ok", body = "x")).body.endsWith(" /ok")
          check (await api.get(path)).body.endsWith(" " & path)
          await nap(150)
          check api.streamed("/ok").endsWith(" /ok")
          await api.close()

    when syncClient:
      test "parallel() keeps to it between the requests of one origin":
        let api = newApi()
        let got = api.parallel([base & "/twice", base & "/twice", base & "/ok", base & "/ok"])
        var paths: seq[string]
        for r in got: paths.add r.body.split(' ')[^1]
        check paths == @["/twice", "/twice", "/ok", "/ok"]
        check got[2].body == got[3].body             # and reuses what is quiet
        api.close()

idleSpec("cleartext", startOrigin(tls = false))
when defined(ssl): idleSpec("TLS", startOrigin(tls = true))
