## Shared spec: a client that is dropped without `close` gives back what it held. Each
## includer imports its client and defines `droppedBackend`, `scenario`, `step` (a proc of
## the client's kind without arguments) and `nap` (see
## test_dropped.nim), then `include`s this. Not named `t*`, so the runner does not compile it
## alone.
import std/atomics
import ./support_idle
when defined(ssl):
  import navi/backend/openssl_ctx
  from navi/backend/lifetime import isClosed
  import ./support_h2answer

type
  Held = object                    ## what is looked at once the client is gone
    contexts, sessions: RootRef
  Knot = ref object                ## a client that is part of a reference cycle
    self: Knot
    api: Navi

proc newApi(): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.timeouts.total = 10_000
  newNavi(cfg)

proc held(api: Navi): Held =
  Held(contexts: api.config.tls.contextStore, sessions: api.config.tls.sessionCache)

template dropped(count: Atomic[int], held: seq[Held]) =
  ## Checks that the connections have ended and the TLS state is freed, however soon the
  ## garbage collector gets to it.
  var naps = 0
  while count.load > 0 and naps < 300:
    GC_fullCollect()
    await nap(10)
    inc naps
  check count.load == 0
  when defined(ssl):
    for h in held:
      check h.contexts.isClosed
      check cast[TlsContextStore](h.contexts).contextCount == 0
      check cast[TlsSessionCache](h.sessions).isClosed
      check cast[TlsSessionCache](h.sessions).sessionCount == 0

proc droppedSpec(name, url: string, count: ptr Atomic[int]) =
  suite "dropped clients (" & droppedBackend & ", " & name & ")":
    test "one that is dropped after a request releases everything":
      scenario:
        var all: seq[Held]
        step one:
          let api = newApi()
          check (await api.get(url)).status == 200
          all.add api.held
        for i in 0 ..< 5: await one()
        dropped(count[], all)

    test "so does one from extend(), and the one it comes from":
      scenario:
        var all: seq[Held]
        step pair:
          let parent = newApi()
          let api = parent.extend(initNaviConfig())
          for x in [parent, api]:
            check (await x.get(url)).status == 200
            all.add x.held
        await pair()
        dropped(count[], all)

    when defined(gcOrc):
      test "so does one in a reference cycle":
        scenario:
          var all: seq[Held]
          step knot:
            let k = Knot(api: newApi())
            k.self = k
            check (await k.api.get(url)).status == 200
            all.add k.api.held
          for i in 0 ..< 5: await knot()
          dropped(count[], all)

    test "a stream whose client is dropped is read to its end":
      scenario:
        var all: seq[Held]
        var sr: StreamResponse
        step open:
          let api = newApi()
          sr = await api.stream(GET, url)
          all.add api.held
        step finish:
          var body = ""
          while true:
            GC_fullCollect()
            let c = await sr.readChunk()
            if c.len == 0: break
            body.add c
          check body.len > 0
          sr = nil
        await open()
        GC_fullCollect()
        await nap(20)
        await finish()
        dropped(count[], all)

droppedSpec("cleartext", startOrigin(tls = false) & "/ok", addr live)
when defined(ssl):
  droppedSpec("TLS", startOrigin(tls = true) & "/ok", addr live)
  droppedSpec("http/2", startAnswers() & "/ok", addr support_h2answer.open)
