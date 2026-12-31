## Shared spec: a client that is dropped without `close` gives back what it held. Each
## includer imports its client and defines `droppedBackend`, `scenario`, `step` (a proc of
## the client's kind without arguments) and `nap` (see
## test_dropped.nim), then `include`s this. Not named `t*`, so the runner does not compile it
## alone.
import std/[atomics, strutils, tables]
import navi/core/pool
import ./support_idle
when defined(ssl):
  import navi/backend/openssl_ctx
  from navi/backend/lifetime import isClosed
  import ./support_h2answer

const
  collectsCycles = defined(gcOrc) or defined(gcRefc)
  closesConns = droppedBackend == "sync" or not defined(gcRefc)
    ## Whether a dropped client closes its connections: see `leaveToLoop`.

type
  Held = object                    ## what is looked at once the client is gone
    contexts, sessions: RootRef
  Knot = ref object                ## a client that is part of a reference cycle
    self: Knot
    api: Navi
    stream: StreamResponse
    ws: WebSocket
  # As a program names them that does not write `Navi`. The compiler makes a copy of the type
  # for these, which `reset` once did not destroy: see navi/private/streamguard.
  OwnClient = typeof(newNavi())
  OwnStream = typeof(StreamResponse)
  OwnSocket = typeof(WebSocket)

proc newApi(): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.timeouts.total = 10_000
  newNavi(cfg)

proc held(api: Navi): Held =
  Held(contexts: api.config.tls.contextStore, sessions: api.config.tls.sessionCache)

proc wipeStack(depth = 20) {.noinline.} =
  ## Overwrite what earlier calls left below this one on the stack. The collector of refc
  ## takes any word there that looks like a reference for one, and keeps what it points to.
  var junk {.volatile.}: array[4096, byte]
  for b in junk.mitems: b = 1
  if depth > 0: wipeStack(depth - 1)
  if junk[depth] != 1: quit "unreachable"          # (so that this is no tail call)

template waitWiped(future: untyped) =
  ## `waitFor`, with the stack wiped ahead of each turn of the event loop: further down the
  ## frames of the loop are in the way.
  let running = future
  while not running.finished:
    wipeStack()
    poll()
  waitFor running                                  # raises its error

proc allClosed(held: seq[Held]): bool =
  when defined(ssl):
    for h in held:
      if not h.contexts.isClosed: return false
  true

template dropped(count: Atomic[int], held: seq[Held]) =
  ## Checks that the connections have ended and the TLS state is freed, however soon the
  ## garbage collector gets to it.
  var naps = 0
  while naps < 300 and ((closesConns and count.load > 0) or not held.allClosed):
    wipeStack()
    GC_fullCollect()
    await nap(10)
    inc naps
  when closesConns: check count.load == 0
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

    test "so does one with timeouts.attempt":
      # In a proc of its own: it once left a reference cycle, which `--mm:arc` never frees
      # (#673). So only the runs with arc would notice.
      scenario:
        var all: seq[Held]
        step one:
          let api = newApi()
          api.config.timeouts.attempt = 8_000
          check (await api.get(url)).status == 200
          all.add api.held
        for i in 0 ..< 5: await one()
        dropped(count[], all)

    test "so does one that leaves a Table, or that is dropped with reset":
      scenario:
        var all: seq[Held]
        step leave:
          var tenants: Table[string, OwnClient]
          for name in ["a", "b", "c"]:
            tenants[name] = newApi()
            check (await tenants[name].get(url)).status == 200
            all.add tenants[name].held
          tenants.del "a"
          tenants.clear()
          var api: OwnClient = newApi()
          check (await api.get(url)).status == 200
          all.add api.held
          reset api
        await leave()
        dropped(count[], all)

    when droppedBackend != "sync" and closesConns:
      test "the TLS state goes at once, the connections with the event loop":
        # The garbage collector may have been in the middle of a change to its tables.
        scenario:
          var clients: seq[Navi]
          step one:
            let api = newApi()
            check (await api.get(url)).status == 200
            clients.add api
          await one()
          await nap(20)
          GC_fullCollect()
          let (state, pool) = (clients[0].held, clients[0].pool)
          let pooled = pool.totalIdle
          clients.setLen(0)
          GC_fullCollect()
          check state.contexts.isClosed
          check pool.totalIdle == pooled
          await nap(20)
          check pool.totalIdle == 0
          dropped(count[], @[state])

    when collectsCycles:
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
  when closesConns:
    suite "streams and WebSockets that leave a Table (" & droppedBackend & ")":
      test "their connections end":
        scenario:
          let (plain, h2) = (startOrigin(tls = false), startAnswers())
          let api = newApi()
          step leave:
            var streams: Table[string, OwnStream]
            var sockets: Table[string, OwnSocket]
            streams["a"] = await api.stream(GET, plain & "/ok")
            api.config.http = {H2}
            sockets["a"] = await api.websocket(h2.replace("https", "wss") & "/reset-ws")
            check live.load == 1
            check support_h2answer.open.load == 1
            streams.del "a"
            sockets.del "a"
          await leave()
          dropped(live, newSeq[Held]())                     # while the client is still in use
          dropped(support_h2answer.open, newSeq[Held]())
          check api.pool.totalIdle == 0
  when collectsCycles:
    suite "dropped in reference cycles (" & droppedBackend & ")":
      test "clients, streams and WebSockets":
        # Again and again: a collector that a destructor has upset shows it later. The
        # first kind has made no request.
        scenario:
          let (tls, h2) = (startOrigin(tls = true), startAnswers())
          var all: seq[Held]
          var kind = 0
          step knot:
            let k = Knot(api: newApi())
            k.self = k
            case kind
            of 1: check (await k.api.get(tls & "/ok")).status == 200
            of 2: k.stream = await k.api.stream(GET, tls & "/ok")
            of 3: k.stream = await k.api.stream(GET, h2 & "/open")
            of 4:
              k.api.config.http = {H2}
              k.ws = await k.api.websocket(h2.replace("https", "wss") & "/reset-ws")
            else: discard
            all.add k.api.held
          for round in 0 ..< 10:
            for k in 0 .. 4:
              kind = k
              for i in 0 ..< 3: await knot()
            GC_fullCollect()
            await nap(1)
          dropped(live, all)
          dropped(support_h2answer.open, all)
