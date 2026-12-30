## Shared spec: one deadline per call and one per attempt, whatever the number of requests
## it takes (#533, #534), and no second request with `retry.noReplay` (#538). Instantiated by
## test_hops.nim, test_hops_async.nim and test_hops_chronos.nim, which import their client
## and define `hopsBackend` and the shim `scenario`.
let origin = startHops()

template timesOut(limitMs, maxHits: int, body: untyped; lateMs = 1500) =
  ## `body` ends with a TimeoutError within `lateMs` after `limitMs`, and after
  ## `maxHits` requests at most.
  hits.store(0)
  let start = getMonoTime()
  var error = "nothing"
  try: body
  except CatchableError as e: error = $e.name & ": " & e.msg
  let ms = (getMonoTime() - start).inMilliseconds.int
  checkpoint error & " after " & $ms & " ms, " & $hits.load & " requests"
  check error.startsWith("TimeoutError")
  check ms >= limitMs - 50 and ms < limitMs + lateMs
  check hits.load <= maxHits

proc newApi(total = 0, attempt = 0, limit = 0): Navi =
  var cfg = initNaviConfig()
  cfg.timeouts.total = total
  cfg.timeouts.attempt = attempt
  cfg.retry.limit = limit
  newNavi(cfg)

suite "one deadline for all requests of a call (" & hopsBackend & ")":
  for (total, attempt) in [(600, 0), (5000, 600)]:
    let what = "total " & $total & ", attempt " & $attempt
    test "request(): redirect hops share it, " & what:
      scenario:
        let api = newApi(total, attempt)
        timesOut(600, 3): discard await api.get(origin & "/hop/0")
        await api.close()

    test "stream(): redirect hops share it, " & what:
      scenario:
        let api = newApi(total, attempt)
        timesOut(600, 3): discard await api.stream(GET, origin & "/hop/0")
        await api.close()

    test "stream(): a server that does not answer, " & what:
      scenario:
        let api = newApi(total, attempt)
        timesOut(600, 1): discard await api.stream(GET, origin & "/silent")
        await api.close()

    test "stream(): it goes on through the body, " & what:
      scenario:
        let api = newApi(total, attempt)
        timesOut(600, 1):
          let s = await api.stream(GET, origin & "/drip")
          while (await s.readChunk()).len > 0: discard
        await api.close()

  test "the answer to a digest challenge shares it":
    scenario:
      let api = newApi(attempt = 400)
      api.config.auth = digestAuth("u", "p")
      timesOut(400, 2): discard await api.get(origin & "/auth")
      timesOut(400, 2): discard await api.stream(GET, origin & "/auth")
      await api.close()

  test "each retry gets a new timeouts.attempt, and all share timeouts.total":
    scenario:
      let api = newApi(attempt = 400, limit = 2)
      timesOut(1200, 6): discard await api.get(origin & "/hop/0")
      check hits.load >= 3
      api.config.timeouts.total = 700
      timesOut(700, 4): discard await api.get(origin & "/hop/0")
      await api.close()

  test "a middleware that asks again does not get more of timeouts.total":
    scenario:
      var cfg = initNaviConfig()
      cfg.timeouts.total = 600
      cfg.retry.limit = 0
      cfg.middleware.add asking
      let api = newNavi(cfg)
      timesOut(600, 4): discard await api.get(origin & "/hop/0")
      await api.close()

  test "timeouts.attempt does not end an SSE stream":
    scenario:
      let api = newApi(attempt = 300)
      let s = await api.sse(origin & "/events", idleTimeoutMs = 5000, reconnect = false)
      check (await s.next()).get.data == "1"
      check (await s.next()).get.data == "2"           # 600 ms later
      await s.close()
      await api.close()

suite "retry.noReplay (" & hopsBackend & ", #538)":
  test "a connection that breaks before the answer is the end, whatever retry.limit is":
    scenario:
      for verb in [GET, PUT]:
        checkpoint $verb
        for noReplay in [false, true]:
          let api = newApi(limit = 2)
          api.config.retry.maxDelay = 10
          api.config.retry.noReplay = noReplay
          hits.store(0)
          expect IOError: discard await api.request(verb, origin & "/close")
          check hits.load == (if noReplay: 1 else: 3)
          await api.close()

  test "retry.limit is for retry.methods only, with an Idempotency-Key too (#645)":
    scenario:
      for (verb, methods) in [(POST, {GET}), (PUT, {GET}), (GET, {}), (POST, {POST})]:
        checkpoint $verb & " with " & $methods
        let api = newApi(limit = 2)
        api.config.retry.maxDelay = 10
        api.config.retry.methods = methods
        hits.store(0)
        expect IOError:
          discard await api.request(verb, origin & "/close",
                                    headers = {"idempotency-key": "k"}.initHeaders)
        check hits.load == (if verb in methods: 3 else: 1)
        await api.close()

  test "so is an expired timeouts.attempt":
    scenario:
      let api = newApi(attempt = 200, limit = 2)
      api.config.retry.noReplay = true
      timesOut(200, 1): discard await api.get(origin & "/silent")
      await api.close()

  test "a status is still retried":
    scenario:
      let api = newApi(limit = 2)
      api.config.retry.maxDelay = 10
      api.config.retry.noReplay = true
      api.config.throwHttpErrors = false
      hits.store(0)
      check (await api.get(origin & "/busy")).status == 503
      check hits.load == 3
      await api.close()

suite "digest auth across redirects (" & hopsBackend & ")":
  template bothWays(api: Navi, target: string, wanted: string, requests: int,
                    hdrs = initHeaders()) =
    discard await api.get(origin & "/old-cookie")
    hits.store(0)
    let r = await api.get(target, headers = hdrs)
    check r.status == 200 and r.body == wanted and hits.load == requests
    api.jar = newCookieJar()
    discard await api.get(origin & "/old-cookie")
    hits.store(0)
    let s = await api.stream(GET, target, headers = hdrs)
    var body = ""
    while true:
      let c = await s.readChunk()
      if c.len == 0: break
      body.add c
    check s.status == 200 and body == wanted and hits.load == requests
    await s.close()

  test "each hop on the origin gets an answer of its own":
    scenario:
      let api = newApi()
      api.config.auth = digestAuth("u", "p")
      bothWays(api, origin & "/digest/0", "in", 6)
      await api.close()

  test "no answer goes to another origin":
    scenario:
      let api = newApi()
      api.config.auth = digestAuth("u", "p")
      bothWays(api, origin & "/digest-to/" & startHops().rsplit(':', 1)[1], "none", 3)
      await api.close()

  test "it goes with a cookie that the challenge has set, but not instead of the caller's":
    scenario:
      for own in [false, true]:
        let api = newApi()
        api.config.auth = digestAuth("u", "p")
        var h = initHeaders()
        if own: h["cookie"] = "mine=1"
        bothWays(api, origin & "/digest-cookie", (if own: "mine=1" else: "n=1"), 2, h)
        await api.close()
