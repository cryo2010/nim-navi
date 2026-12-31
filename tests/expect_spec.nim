## Shared spec: when an http/1.1 client sends a request body, with and without
## `Expect: 100-continue`. Instantiated by test_expect.nim, test_expect_async.nim and
## test_expect_chronos.nim, which import their client and define `expectBackend` and the
## shims `scenario` and `sinkInto`.
from std/os import nil
from std/monotimes import getMonoTime, `-`
from std/times import initDuration, `<`
let origin = startExpecting()

proc newApi(expectMs = 0): Navi =
  var cfg = initNaviConfig()
  cfg.http = {H1}
  cfg.throwHttpErrors = false
  cfg.expectContinueMs = expectMs
  cfg.timeouts.total = 5_000
  cfg.retry.limit = 0
  newNavi(cfg)

template outcome(api: Navi, path: string, send: untyped, how: string): string =
  ## Status and body, or the name of the error.
  block:
    let producer = BodyProducer(send)
    var got = ""
    try:
      case how
      of "request":
        let r = await api.request(POST, origin & path, body = producer)
        got = $r.status & " " & r.body
      of "sink":
        var body = ""
        let r = await api.request(POST, origin & path, initHeaders(), producer,
          sinkInto(body))
        got = $r.status & " " & (if body.len > 0: body else: r.body)
      else:
        let sr = await api.stream(POST, origin & path, body = producer)
        got = $sr.status & " "
        while true:
          let c = await sr.readChunk()
          if c.len == 0: break
          got.add c
        await sr.close()
    except CatchableError as e: got = $e.name
    got

const ways = ["request", "sink", "stream"]

suite "http/1.1 request bodies (" & expectBackend & ")":
  test "no interim response but the 100 releases the body (#626)":
    scenario:
      for how in ways:
        checkpoint how
        let api = newApi(expectMs = 60_000)
        var pulls = 0
        proc once(): string =
          inc pulls
          if pulls == 1: "x" else: ""
        early.store(0)
        check api.outcome("/hints", once, how) == "200 fine"
        check early.load == 0
        pulls = 0
        check api.outcome("/hints-refused", once, how) == "413 nope"
        check pulls == 0
        await api.close()

  test "a flood of interim responses holds up nothing else (#626)":
    # Least of all the timer of the total timeout, which needs a turn of the event loop.
    scenario:
      for how in ways:
        checkpoint how
        let api = newApi(expectMs = 20_000)
        api.config.timeouts.total = 500
        proc none(): string = ""
        let begun = getMonoTime()
        check api.outcome("/hints-flood", none, how) == "TimeoutError"
        check getMonoTime() - begun < initDuration(seconds = 10)
        await api.close()

  test "a final head right behind the 100 does not withhold the body (#628)":
    scenario:
      for how in ways:
        checkpoint how
        let api = newApi(expectMs = 60_000)
        var pulls = 0
        proc once(): string =
          inc pulls
          if pulls == 1: "x" else: ""
        check api.outcome("/together", once, how) == "200 fine"
        await api.close()

  test "a chunk is on its way before the producer is asked for the next (#627)":
    scenario:
      for how in ways:
        checkpoint how
        let api = newApi()
        var pulls = 0
        var arrived = true
        proc slow(): string =
          inc pulls
          if pulls > 3: return ""
          # The server must have all the chunks before, however long this one takes.
          for i in 0 ..< 1000:
            if bodyBytes.load >= (pulls - 1) * "5\r\nchunk\r\n".len: return "chunk"
            os.sleep(1)
          arrived = false
          "chunk"
        bodyBytes.store(0)
        check api.outcome("/echo", slow, how) == "200 fine"
        check arrived
        await api.close()

  test "a refusal in the middle of a slow upload is heard (#627)":
    scenario:
      for how in ways:
        checkpoint how
        let api = newApi()
        var pulls = 0
        proc endless(): string =
          inc pulls
          if pulls == 1: return "first"
          if pulls == 2:
            for i in 0 ..< 1000:
              if refused.load: break
              os.sleep(1)
          os.sleep(1)
          if pulls < 1000: "more" else: ""        # less than one write of 16 KiB
        refused.store(false)
        check api.outcome("/refuse", endless, how) == "413 nope"
        check pulls < 1000
        await api.close()
