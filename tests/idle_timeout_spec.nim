## Shared spec: `idleConnTimeout` closes idle connections by itself. The includer imports
## its client and defines `idleBackend`, `scenario` and `nap` (see
## test_idle_timeout_async.nim). Not named `t*`, so the runner does not compile it alone.
import std/[atomics, os]
import ./support_idle
when defined(ssl): import ./support_h2answer

proc newApi(idleMs: int): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.idleConnTimeout = idleMs
  newNavi(cfg)

proc idleTimeoutSpec(name, base: string, count: ptr Atomic[int]) =
  let url = base & "/ok"
  let unended = base & (if name == "http/2": "/open" else: "/ok")   # (or not read, on h1)
  template ends(): bool =
    ## Whether the origin sees the connections end with no request to bring it about.
    var naps = 0
    while count[].load > 0 and naps < 500:
      await nap(10)
      inc naps
    count[].load == 0

  suite "idleConnTimeout (" & idleBackend & ", " & name & ")":
    test "a client that goes quiet closes its connections":
      scenario:
        let api = newApi(100)
        for i in 0 ..< 2:                      # the second time after it had none
          let a = api.get(url)
          let b = api.get(url)
          check (await a).status == 200
          check (await b).status == 200
          check ends()
        await api.close()

    test "a connection in use is left alone, and without a timeout every one is":
      scenario:
        let busy = newApi(100)
        let sr = await busy.stream(GET, unended)
        await nap(400)
        check count[].load == 1
        check (await sr.readChunk()).len > 0
        await sr.close()
        await busy.close()
        check ends()
        let api = newApi(0)
        check (await api.get(url)).status == 200
        await nap(400)
        check count[].load == 1
        await api.close()
        check ends()

    test "a dropped client does not have to wait for it":
      scenario:
        step one:
          let api = newApi(60_000)
          check (await api.get(url)).status == 200
        await one()
        GC_fullCollect()
        check ends()

  when defined(ssl):
    if name == "http/2":
      suite "idleConnTimeout and a shared connection (" & idleBackend & ")":
        test "the time runs from the end of the last request":
          scenario:
            connections.store(0)
            let api = newApi(2000)
            let sr = await api.stream(GET, unended)
            await nap(2700)
            check (await api.get(url)).status == 200      # it joins that one
            await nap(2700)
            await sr.close()
            await nap(700)
            check (await api.get(url)).status == 200
            check connections.load == 1
            await api.close()

        test "a new connection lives to see its first request on a busy event loop":
          scenario:
            var done = false
            proc hog() {.async.} =
              while not done:
                os.sleep(60)                     # (blocks the loop)
                await nap(1)
            let hogging = hog()
            for i in 0 ..< 10:
              let api = newApi(20)
              api.config.retry.limit = 0
              check (await api.post(url, body = "x")).status == 200
              await api.close()
            done = true
            await hogging

idleTimeoutSpec("cleartext", startOrigin(tls = false), addr live)
when defined(ssl):
  idleTimeoutSpec("TLS", startOrigin(tls = true), addr live)
  idleTimeoutSpec("http/2", startAnswers(), addr support_h2answer.open)
