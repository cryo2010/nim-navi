## Shared spec for the reuse of idle http/1.1 connections, on every native client. Each
## includer imports its client and defines `idleBackend`, `syncClient`, `scenario` and
## `nap` (see test_idle.nim), then `include`s this. Not named `t*`, so the runner does
## not compile it alone.
import std/[atomics, os, strutils]

proc idleSpec(name, base: string, proxy = "") =
  proc newApi(): Navi =
    ## A client that neither retries nor replays, so that a connection it should not have
    ## used shows.
    var cfg = initNaviConfig()
    cfg.tls.insecureSkipVerify = true
    cfg.http = {H1}
    if proxy.len > 0:
      cfg.proxy = proxy
      cfg.tls.caFile = currentSourcePath.parentDir / "fixtures" / "tls" / "localhost.cert.pem"
    cfg.prefixUrl = base
    cfg.retry.limit = 0
    cfg.retry.noReplay = true
    cfg.timeouts.total = 10_000
    newNavi(cfg)

  template streamed(api: Navi, path: string, with = initHeaders()): string =
    block:
      let sr = await api.stream(GET, path, headers = with)
      var all = ""
      while true:
        let c = await sr.readChunk()
        if c.len == 0: break
        all.add c
      all

  template settle() =
    ## Until the origin has sent all that follows its answers, and it has arrived.
    var naps = 0
    while answering.load > 0 and naps < 2000:
      await nap(5)
      inc naps
    if proxy.len > 0:              # it holds things back for a while, longer on a busy machine
      proxyIdle.store(0)
      while proxied.load > 0 and proxyIdle.load < 5 and naps < 2000:
        await nap(5)
        inc naps
    await nap(50)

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
        var seen: seq[string]                     # (the origin itself does not comply)
        template fresh(answer: string) =
          let body = answer
          check body.endsWith(" /ok")
          check body notin seen
          seen.add body
        fresh (await api.get("/ok", headers = close)).body
        fresh (await api.get("/ok", headers = close)).body
        fresh api.streamed("/ok", with = close)
        fresh (await api.get("/ok")).body
        check api.streamed("/ok") == seen[^1]     # and it does again without the field
        await api.close()

    test "a session ticket is not taken for data":
      scenario:
        let api = newApi()
        let first = (await api.get("/ticket")).body.split(' ')[0]
        settle()
        check (await api.get("/ticket")).body == first & " /ticket"
        settle()
        check api.streamed("/ok") == first & " /ok"
        await api.close()

    for path in ["/twice", "/pair", "/late", "/byte"]:
      test "what comes after a response is not taken for the next one: " & path:
        scenario:
          let api = newApi()
          let first = (await api.get(path)).body.split(' ')
          check first[1] == path
          settle()
          let second = (await api.get(path)).body.split(' ')
          check second[1] == path
          check second[0] != first[0]
          settle()
          check api.streamed(path).split(' ')[1] == path
          settle()
          check api.streamed("/ok").split(' ')[1] == "/ok"
          await api.close()

    test "the body of an answer to a HEAD is not taken for the next one":
      scenario:
        let api = newApi()
        check (await api.head("/ok")).body == ""
        settle()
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
            settle()
            check (await api.post("/ok", body = "x")).body.endsWith(" /ok")
          check (await api.get(path)).body.endsWith(" " & path)
          settle()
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

      test "parallel() never returns a response that did not arrive":
        let api = newApi()
        expect KeepAliveRaceError:
          discard api.parallel([base & "/ok", base & "/first", base & "/ok"])
        expect IOError: discard api.parallel([base & "/ok", base & "/half"])
        api.config.retry.noReplay = false            # a dead connection may be replaced
        for i in 0 ..< 2:                            # (the second time it is a pooled one)
          let got = api.parallel([base & "/ok", base & "/first", base & "/ok"])
          var paths: seq[string]
          for r in got: (check r.status == 200; paths.add r.body.split(' ')[^1])
          check paths == @["/ok", "/first", "/ok"]
        expect IOError: discard api.parallel([base & "/half"])
        api.close()

idleSpec("cleartext", startOrigin(tls = false))
when defined(ssl):
  idleSpec("TLS", startOrigin(tls = true))
  idleSpec("TLS inside an https:// proxy's", startOrigin(tls = true),
           startOrigin(tls = true, proxy = true))
