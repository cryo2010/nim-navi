## Shared spec for http/1.1 answers that go wrong, on every native client. Each includer
## imports its client and defines `badBackend` and `scenario` (see test_bad_answer.nim),
## then `include`s this. Not named `t*`, so the runner does not compile it alone.
import std/atomics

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

badAnswerSpec("cleartext", startOrigin(tls = false))
when defined(ssl): badAnswerSpec("TLS", startOrigin(tls = true))
