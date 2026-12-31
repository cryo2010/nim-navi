## Shared spec for `stream()` with a request body: full duplex, on every native client
## over http/1.1 and h2, or over h3 when the environment names an origin for it. Each
## includer imports its client and defines `duplexBackend`, `syncClient`, and the shims
## `scenario`, `nap`, `chunks` and `blobs` below, then `include`s this. Not named `t*`, so the
## runner does not compile it alone.
##
## `scenario:` runs its block as an async proc (or inline on the sync client).
## `chunks(n, body)` is a body producer that runs `body` before each of its `n` chunks,
## with `i` the index of the chunk, and yields "chunk <i>;". `blobs(n, chunk)` is one that
## yields `chunk` `n` times.
import std/[strutils, times, sets]
from std/os import getCurrentProcessId, getEnv
when defined(posix):
  from std/posix import fcntl, F_GETFD
  from ./support_port import cutWrites

type Leg = object
  name, base: string
  http: set[HttpVersion]
  version: string      ## what the exchange must have run on

proc newClient(leg: Leg, readMs = 0, totalMs = 0): Navi =
  var cfg = initNaviConfig()
  cfg.tls.insecureSkipVerify = true
  cfg.http = leg.http
  cfg.timeouts.read = readMs
  cfg.timeouts.total = totalMs
  cfg.prefixUrl = leg.base
  newNavi(cfg)

template newApi(leg: Leg, readMs = 0, totalMs = 0): Navi =
  block:
    let api = newClient(leg, readMs, totalMs)
    if H3 in leg.http: discard await api.get("/outcome/none")   # learn the Alt-Svc
    api

var serial = 0
proc fresh(): string =
  ## An upload name nothing else uses, another run against the same h3 origin included.
  inc serial
  duplexBackend & "-" & $getCurrentProcessId() & "-" & $serial

proc wanted(n: int): string =
  for i in 0 ..< n: result.add "chunk " & $i & ";"

template outcome(api: Navi, id, want: string): string =
  ## What the origin made of upload `id`, once it is `want` or 4 s have passed; one it has
  ## not heard of after 1 s was given up before it got there.
  block:
    var got = ""
    for i in 0 ..< 200:
      got = (await api.get("/outcome/" & id)).body
      if want in got or (i >= 50 and got.startsWith("0 ")): break
      await nap(20)
    got

template cutShort(api: Navi, id: string): bool =
  ## Whether the origin saw upload `id` once, and end without its end marker. A request
  ## given up before the server got round to reading it may leave no trace at all.
  block:
    let got = api.outcome(id, "aborted")
    checkpoint "outcome: " & got
    got.startsWith("1 aborted ") or got.startsWith("0 ")

template readAll(sr: StreamResponse): string =
  block:
    var all = ""
    while true:
      let c = await sr.readChunk()
      if c.len == 0: break
      all.add c
    all

template failureOf(body: untyped): string =
  ## Name and message of what `body` raises, "" when nothing.
  block:
    var got = ""
    try: body
    except CatchableError as e: got = $e.name & ": " & e.msg
    got

proc firstLine(s: string): string = s.split('\n')[0]     # without an async traceback
template readError(sr: StreamResponse): string =
  firstLine(failureOf(block: discard await sr.readChunk()))
template drainError(sr: StreamResponse): string =
  firstLine(failureOf(block: discard drained(sr)))

proc openFds(): int =
  when defined(posix):
    for fd in 0 ..< 1024:              # (listing /dev/fd misses some now and then)
      if fcntl(fd.cint, F_GETFD) != -1: inc result

when not syncClient:
  proc endless(made: ref int): auto =
    chunks(100_000):
      inc made[]
      await nap(2)

proc duplexSpec(leg: Leg) =
  suite "stream() with a request body (" & duplexBackend & ", " & leg.name & ")":
    test "the response is read while the body is still being produced":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        var made = 0
        var seen = 0
        when syncClient:
          let body = chunks(40): (nap(3); inc made)
        else:
          # Every chunk after the first waits for the echo of the one before it, so any
          # end-to-end buffering in either direction is a deadlock.
          let body = chunks(40):
            while seen < i: await nap(1)
            inc made
        let sr = await api.stream(POST, "/echo/" & id, body = body)
        check sr.status == 200
        check sr.httpVersion == leg.version
        check not sr.bodySent
        var got = await sr.readChunk()
        check made < 40
        while true:
          seen = got.count(';')
          let c = await sr.readChunk()
          if c.len == 0: break
          got.add c
        check got == wanted(40)
        check sr.bodySent
        checkpoint "outcome: " & api.outcome(id, "complete")
        check api.outcome(id, "complete").startsWith("1 complete " & $wanted(40).len & " ")
        await api.close()

    when not syncClient:
      if H3 notin leg.http:
        test "an upload that the server stops taking is a timeout, not an end":
          # The write notices and hangs up. Often the read sees that before the write has told
          # why, so there are several.
          scenario:
            var clients: seq[Navi]
            var all: seq[Future[Response]]
            for _ in 1 .. 8:                     # a client each, or h2 would share the connection
              clients.add newApi(leg, readMs = 500)
              clients[^1].config.retry.limit = 0
              all.add clients[^1].post("/chatty/" & fresh(), body = repeat('x', 8_000_000))
            for each in all:
              check failureOf(block: discard await each).startsWith("TimeoutError: ")
            for api in clients: await api.close()

    when defined(posix):
      if H3 notin leg.http:
        test "an answer that has arrived survives writes that fail":
          scenario:
            var want = ""
            for i in 0 ..< 100: want.add $i & ","
            for streamed in [true, false]:
              checkpoint "streamed " & $streamed
              let api = newApi(leg)
              let id = fresh()
              let body = chunks(20):
                if i == 1:
                  while burstPort(id) == 0: await nap(2)
                  cutWrites(burstPort(id))
              if streamed:
                let sr = await api.stream(POST, "/burst/" & id, body = body)
                check readAll(sr) == want
              else:
                check (await api.request(POST, "/burst/" & id, body = body)).body == want
              await api.close()

    test "after an error every read raises it, and none tells of an end of the body":
      scenario:
        let other = newApi(leg)
        for how in ["cut short", "timeout", "token", "sink"]:
          checkpoint how
          let api = newApi(leg, totalMs = if how == "timeout": 500 else: 0)
          let token = if how == "token": newCancelToken() else: nil
          let id = fresh()
          let route = if how == "cut short": "/half/" else: "/stall/"
          let sr = await api.stream(GET, route & id, cancel = token)
          var want = "TimeoutError"
          if how == "sink":
            want = "KeyError: no"
            let why = failureOf:
              sr.each(c): raise newException(KeyError, "no")
            check want in why
          else:
            check (await sr.readChunk()) in ["hi", "no"]
            if how == "token":
              want = "RequestCancelledError"
              token.cancel()
            elif how == "cut short": want = "Error: "
          let first = readError(sr)
          check want in first
          for _ in 1 .. 2:
            check readError(sr) == first
          check drainError(sr) == first
          check sr.trailers.len == 0
          await sr.close()
          check readError(sr) == first
          discard await other.get("/release/" & id)
          await api.close()
        await other.close()

    when not syncClient:
      test "a sink that is busy does not outlast the timeout or the token":
        scenario:
          let other = newApi(leg)
          for how in ["timeout", "token"]:
            checkpoint how
            let api = newApi(leg, totalMs = if how == "timeout": 600 else: 0)
            let token = if how == "token": newCancelToken() else: nil
            let id = fresh()
            let sr = await api.stream(GET, "/stall/" & id, cancel = token)
            var fed = 0
            proc trip() {.async.} =
              await nap(300)
              if token != nil: token.cancel()
            let tripping = trip()
            let t0 = epochTime()
            let why = failureOf:
              sr.each(c):
                inc fed
                await nap(3000)
            check (if how == "timeout": "TimeoutError" else: "RequestCancelledError") in why
            check epochTime() - t0 < 1.5
            check fed == 1
            await tripping
            discard await other.get("/release/" & id)
            await sr.close()
            await api.close()
          await other.close()

    when not syncClient:
      test "a request that is given up while nobody reads is not carried out":
        scenario:
          let other = newApi(leg)
          for how in ["token", "timeout"]:
            for kind in ["buffered", "produced"]:
              checkpoint how & ", " & kind
              let api = newApi(leg, totalMs = if how == "timeout": 500 else: 0)
              let token = if how == "token": newCancelToken() else: nil
              let id = fresh()
              let sr =
                if kind == "buffered":
                  await api.stream(POST, "/stall/" & id, cancel = token,
                                   body = repeat('x', 6_000_000))
                else:
                  await api.stream(POST, "/stall/" & id, cancel = token,
                                   body = blobs(60, repeat('x', 100_000)))
              await nap(200)                         # it waits for the server
              if token != nil: token.cancel()
              await nap(400)
              discard await other.get("/release/" & id)
              check other.cutShort(id)
              check not sr.bodySent
              let want = if how == "token": "RequestCancelledError" else: "TimeoutError"
              for _ in 1 .. 2: check want in readError(sr)
              await sr.close()
              await api.close()
          await other.close()

    when not syncClient:
      test "an upload that is cancelled at any moment never looks complete":
        scenario:
          let api = newApi(leg)
          var ids: seq[string]
          for turns in 0 ..< 240:
            let id = fresh()
            let token = newCancelToken()
            proc trip() {.async.} =
              for _ in 0 ..< turns div 2: await nap(0)
              token.cancel()
            proc open(): Future[string] {.async.} =
              return failureOf:
                let sr = await api.stream(POST, "/echo/" & id, cancel = token,
                                          body = chunks(100_000_000, await nap(0)))
                discard readAll(sr)
            let opening = open()
            await trip()
            check "RequestCancelledError" in await opening
            ids.add id
          await nap(200)
          for id in ids:
            let got = (await api.get("/outcome/" & id)).body
            checkpoint got
            check "complete" notin got
          await api.close()

    test "a producer that answers a give-up with the end of the body does not end it":
      # To the server a part of the body would be the whole of it.
      scenario:
        let other = newApi(leg)
        for (how, route) in [("token", "/echo/"), ("timeout", "/echo/"),
                             ("token", "/hold/"), ("timeout", "/hold/")]:   # (no answer)
          checkpoint how & " " & route
          let api = newApi(leg, totalMs = if how == "timeout": 500 else: 0)
          let token = newCancelToken()
          let id = fresh()
          var pulls = 0
          when syncClient:
            let body: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
              inc pulls
              if pulls == 1: return "a part"
              {.cast(gcsafe).}:
                if how == "token": token.cancel()
                else: nap(700)
          else:
            let body = proc(): Future[string] {.async.} =
              inc pulls
              if pulls == 1: return "a part"
              try: await nap(900)
              except CatchableError: discard
              return ""
            proc trip() {.async.} =
              await nap(300)
              if how == "token": token.cancel()
            let tripping = trip()
          let why = failureOf:
            let sr = await api.stream(POST, route & id, cancel = token, body = body)
            when not syncClient: await nap(1200)      # nobody reads meanwhile
            check not sr.bodySent
            discard readAll(sr)
          check (if how == "timeout": "TimeoutError" else: "RequestCancelledError") in why
          when not syncClient: await tripping
          check other.cutShort(id)
          await api.close()
        await other.close()

    test "nor does one that answers a give-up of request() so":
      scenario:
        let other = newApi(leg)
        for kind in (when syncClient: @["sync"] else: @["sync", "async"]):
          for how in ["token", "timeout"]:
            checkpoint kind & " " & how
            let api = newApi(leg, totalMs = if how == "timeout": 500 else: 0)
            let token = newCancelToken()
            let id = fresh()
            proc giveUp() =
              if how == "token": token.cancel() else: os.sleep(700)
            var pulls = 0
            var why = ""
            if kind == "sync":
              let body: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
                inc pulls
                if pulls == 1: return "a part"
                {.cast(gcsafe).}: giveUp()
              why = failureOf:
                discard await api.request(POST, "/echo/" & id, body = body, cancel = token)
            when not syncClient:
              if kind == "async":
                let body = proc(): Future[string] {.async.} =
                  inc pulls
                  if pulls == 1: return "a part"
                  await nap(20)
                  {.cast(gcsafe).}: giveUp()
                  return ""
                why = failureOf:
                  discard await api.request(POST, "/echo/" & id, body = body, cancel = token)
            check (if how == "timeout": "TimeoutError" else: "RequestCancelledError") in why
            check pulls == 2
            check other.cutShort(id)
            await api.close()
        await other.close()

    test "nor does one that a middleware brought along or reads":
      scenario:
        let other = newApi(leg)
        for (how, reads) in [("token", false), ("timeout", false), ("token", true),
                             ("timeout", true)]:
          checkpoint how & " reads=" & $reads
          let api = newApi(leg, totalMs = if how == "timeout": 500 else: 0)
          let token = newCancelToken()
          let id = fresh()
          var pulls = 0
          let own: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
            inc pulls
            if pulls == 1: return "a part"
            {.cast(gcsafe).}:
              if how == "token": token.cancel() else: os.sleep(700)
          proc change(ctx: NaviContext) =
            if not reads:
              ctx.req.bodyStream = own
              return
            var all = ""                 # as one that signs the body
            while true:
              let chunk = ctx.req.bodyStream()
              if chunk.len == 0: break
              all.add chunk
            ctx.req.bodyStream = nil
            ctx.req.body = all
          when syncClient:
            proc bring(ctx: NaviContext) =
              change(ctx)
              ctx.next()
          else:
            proc bring(ctx: NaviContext) {.async.} =
              {.cast(gcsafe).}:
                {.cast(raises: [CatchableError]).}: change(ctx)
              await ctx.next()
          api.config.middleware = @[NaviMiddleware(bring)]
          let none: BodyProducer = proc(): string = ""
          let why = failureOf:
            discard await api.request(POST, "/echo/" & id, body = (if reads: own else: none),
                                      cancel = token)
          check (if how == "timeout": "TimeoutError" else: "RequestCancelledError") in why
          check other.cutShort(id)
          await api.close()
        await other.close()

    test "nor does one that answers the end of an attempt so":
      scenario:
        let other = newApi(leg)
        for kind in (when syncClient: @["sync"] else: @["sync", "async"]):
          checkpoint kind
          let api = newApi(leg)
          api.config.timeouts.attempt = 400
          let id = fresh()
          var pulls = 0
          var why = ""
          if kind == "sync":
            let body: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
              inc pulls
              if pulls == 1: return "a part"
              os.sleep(600)
            why = failureOf:
              discard await api.request(POST, "/echo/" & id, body = body)
          when not syncClient:
            if kind == "async":
              let body = proc(): Future[string] {.async.} =
                inc pulls
                if pulls == 1: return "a part"
                try: await nap(600)
                except CatchableError: discard
                return ""
              why = failureOf:
                discard await api.request(POST, "/echo/" & id, body = body)
          check "TimeoutError" in why
          check other.cutShort(id)
          await api.close()
        await other.close()

    when declared(cancelAndWait):
      test "nor does one that answers the cancellation of its caller so":
        scenario:
          let other = newApi(leg)
          for total in [0, 5000]:
            checkpoint $total
            let api = newApi(leg, totalMs = total)
            let id = fresh()
            var pulls = 0
            let body = proc(): Future[string] {.async.} =
              inc pulls
              if pulls == 1: return "a part"
              try: await nap(3000)
              except CatchableError: discard
              return ""
            let request = api.request(POST, "/echo/" & id, body = body)
            await nap(200)
            await request.cancelAndWait()
            check request.cancelled
            check other.cutShort(id)
            await api.close()
          await other.close()

    test "a request that is given up by its late trailers does not end the body":
      scenario:
        let other = newApi(leg)
        for how in ["token", "timeout"]:
          checkpoint how
          let api = newApi(leg, totalMs = if how == "timeout": 400 else: 0)
          let token = newCancelToken()
          let id = fresh()
          let why = failureOf:
            let sr = await api.stream(POST, "/hold/" & id, cancel = token, body = chunks(2),
              trailersAtEnd = proc(): Headers =
                if how == "token": token.cancel() else: os.sleep(600))
            discard readAll(sr)
          check (if how == "timeout": "TimeoutError" else: "RequestCancelledError") in why
          check other.cutShort(id)
          await api.close()
        await other.close()

    test "a handle that was closed has nothing more to read":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        let sr = await api.stream(GET, "/stall/" & id)
        await sr.close()
        check (await sr.readChunk()) == ""
        check "already drained or closed" in drainError(sr)
        discard await api.get("/release/" & id)
        await api.close()

    test "every kind of body goes through, and the connection is reused":
      scenario:
        let api = newApi(leg)
        # The echo of a body larger than every buffer on the way only fits when both
        # directions move at once.
        let big = repeat("0123456789abcdef", 256 * 1024)
        block:
          let sr = await api.stream(POST, "/echo/" & fresh(), body = big)
          check readAll(sr) == big
          check sr.bodySent
        block:
          let sr = await api.stream(POST, "/sink/" & fresh(), body = big)
          check readAll(sr) == $big.len
        block:
          let sr = await api.stream.post("/echo/" & fresh(), body = "small")
          check readAll(sr) == "small"
        block:
          let sr = await api.stream.put("/echo/" & fresh(), body = %*{"a": 1})
          check readAll(sr) == """{"a":1}"""
        block:
          var left = 3
          let p: BodyProducer = proc(): string =
            if left > 0: (dec left; result = "sync;")
          let sr = await api.stream.patch("/echo/" & fresh(), body = p)
          check readAll(sr) == "sync;sync;sync;"
        block:
          let it: BodyIterator = iterator(): string {.closure.} =
            for i in 0 .. 2: yield "it;"
          let sr = await api.stream(POST, "/echo/" & fresh(), body = it)
          check readAll(sr) == "it;it;it;"
        block:
          let sr = await api.stream(POST, "/echo/" & fresh())
          check readAll(sr) == ""
          check sr.bodySent
        let before = connectionsMade()         # (stays 0 over h3)
        for _ in 0 ..< 5:
          let sr = await api.stream(POST, "/echo/" & fresh(), body = chunks(3))
          check readAll(sr) == wanted(3)
        check connectionsMade() <= before + 1
        await api.close()

    test "a body that went out whole counts as sent, however fast the answer":
      scenario:
        let api = newApi(leg)
        let some = repeat('x', 700_000)
        var missed = 0
        for _ in 0 ..< 40:
          let sr = await api.stream(POST, "/echo/" & fresh(), body = some)
          check readAll(sr).len == some.len
          if not sr.bodySent: inc missed
        check missed == 0
        await api.close()

    test "trailers known up front and at the end of the body reach the server":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        var made = 0
        var askedAt = -1
        let sr = await api.stream(POST, "/sink/" & id, body = chunks(5, inc made),
          trailers = initHeaders({"x-early": "1"}),
          trailersAtEnd = proc(): Headers =
            askedAt = made
            initHeaders({"x-late": "2"}))
        check readAll(sr) == $wanted(5).len
        check askedAt == 5
        let got = api.outcome(id, "complete")
        check "x-early=1;" in got
        check "x-late=2;" in got
        await api.close()

    test "the response's trailers are there once its body has ended":
      scenario:
        let api = newApi(leg)
        template open(): untyped =
          await api.stream(POST, "/echo/" & fresh(), body = chunks(3),
                           trailers = initHeaders({"x-sum": "42"}))
        block:                               # pulled
          let sr = open()
          check sr.trailers.len == 0
          var got = await sr.readChunk()
          check sr.trailers.len == 0
          while true:
            let c = await sr.readChunk()
            if c.len == 0: break
            got.add c
          check got == wanted(3)
          check sr.trailers.get("x-echo-x-sum") == "42"
          check not sr.headers.contains("x-echo-x-sum")
          check (await sr.readChunk()) == ""   # and stay
          check sr.trailers.len == 1
        block:                               # pushed
          let sr = open()
          check drained(sr) == wanted(3)
          check sr.trailers.get("x-echo-x-sum") == "42"
        block:                               # a download that may arrive in one piece
          let sr = await api.stream(GET, "/trailed/" & fresh())
          check sr.trailers.len == 0
          check readAll(sr) == "body"
          check sr.trailers.get("x-sum") == "7"
        block:                               # none sent
          let sr = await api.stream(GET, "/early/" & fresh())
          check readAll(sr) == "early"
          check sr.trailers.len == 0
        block:                               # not read to the end
          let sr = open()
          discard await sr.readChunk()
          await sr.close()
          check sr.trailers.len == 0
        await api.close()

    test "late trailers cannot smuggle a header, and fail the request":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        let why = failureOf:
          let sr = await api.stream(POST, "/sink/" & id, body = chunks(2),
            trailersAtEnd = proc(): Headers = initHeaders({"x-a": "b\r\nx-evil: 1"}))
          discard readAll(sr)
        check "ValueError" in why
        check api.cutShort(id)
        await api.close()

    test "a response that ends first is complete, and cuts the upload short":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        var made = 0
        let body = chunks(100_000):
          inc made
          await nap(2)
        let sr = await api.stream(POST, "/early/" & id, body = body)
        check sr.status == 200
        check readAll(sr) == "early"
        check not sr.bodySent
        check api.cutShort(id)
        let stoppedAt = made
        await nap(60)
        check made <= stoppedAt + 1          # nobody goes on asking for chunks
        # The client is still good for the next request.
        check (await api.post("/sink/" & fresh(), body = "after")).body == "5"
        await api.close()

    test "a failing producer fails the read and aborts the request":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        var got = ""
        var sent = false
        let why = failureOf:
          let body = chunks(10):
            if i == 5:
              await nap(30)
              raise newException(ValueError, "source broke")
          let sr = await api.stream(POST, "/echo/" & id, body = body)
          try:
            while true:
              let c = await sr.readChunk()
              if c.len == 0: break
              got.add c
          finally: sent = sr.bodySent
        check why.startsWith("ValueError: source broke")
        check not sent
        check wanted(5).startsWith(got)
        check api.cutShort(id)
        await api.close()

    test "a producer that fails before the headers fails the open":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        let why = failureOf:
          let body = chunks(10):
            if i == 2: raise newException(ValueError, "source broke")
          let sr = await api.stream(POST, "/hold/" & id, body = body)
          discard readAll(sr)
        check why.startsWith("ValueError: source broke")
        check api.cutShort(id)
        await api.close()

    if leg.name == "http/1.1":
      test "a proxy that reads the requests itself gets its credentials with every body":
        scenario:
          var cfg = initNaviConfig()
          cfg.http = {H1}
          cfg.proxy = "http://me:secret@" & leg.base["http://".len .. ^1]
          let api = newNavi(cfg)
          for size in [0, 10, 200_000]:
            let sr = await api.stream(POST, "http://origin.test/auth/" & fresh(),
                                      body = repeat('x', size))
            check readAll(sr) == "Basic bWU6c2VjcmV0"
          let sr = await api.stream(POST, "http://origin.test/auth/" & fresh(),
                                    body = chunks(3))
          check readAll(sr) == "Basic bWU6c2VjcmV0"
          await api.close()

    test "closing the handle aborts the upload":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        var made = 0
        let body = chunks(100_000):
          inc made
          await nap(2)
        let sr = await api.stream(POST, "/echo/" & id, body = body)
        discard await sr.readChunk()
        await sr.close()
        check not sr.bodySent
        check api.cutShort(id)
        let stoppedAt = made
        await nap(60)
        check made <= stoppedAt + 1
        await api.close()

    test "the total deadline ends a stalled exchange, and the upload with it":
      scenario:
        let api = newApi(leg, totalMs = 600)
        let id = fresh()
        let t0 = epochTime()
        let why = failureOf:
          let sr = await api.stream(POST, "/stall/" & id, body = chunks(100_000, await nap(2)))
          discard readAll(sr)
        check "TimeoutError" in why
        check epochTime() - t0 < 5.0
        let other = newApi(leg)
        discard await other.get("/release/" & id)
        check other.cutShort(id)
        await other.close()
        await api.close()

    test "giving up while the server takes no more of the body is quick and clean":
      scenario:
        let chunk = repeat('x', 48 * 1024)       # (goes out in one write, framing included)
        # "stall" withholds the h2 window, "wedge" leaves the TCP connection unread.
        for (route, how) in [("stall", "close"), ("stall", "read timeout"),
                             ("stall", "deadline"), ("stall", "cancel"),
                             ("wedge", "close"), ("wedge", "read timeout"),
                             ("wedge", "deadline"), ("wedge", "cancel")]:
          if route == "wedge" and leg.version != "HTTP/2": continue
          if how == "cancel" and syncClient: continue      # (cooperative there)
          if how == "read timeout" and leg.version == "HTTP/3": continue   # (none there)
          let api = newApi(leg, readMs = (if how == "read timeout": 1_000 else: 0),
                           totalMs = (if how == "deadline": 700 else: 0))
          let id = fresh()
          let token = newCancelToken()
          let sr = await api.stream(POST, "/" & route & "/" & id, cancel = token,
                                    body = blobs(1600, chunk))
          var got = await sr.readChunk()
          var late = 0.0
          if how == "close":
            when not syncClient: await nap(200)            # the socket fills up
            let t0 = epochTime()
            await sr.close()
            late = epochTime() - t0
          else:
            let t0 = epochTime()
            var cancelled = t0
            when not syncClient:
              if how == "cancel":
                proc trip() {.async.} =
                  await nap(200)
                  cancelled = epochTime()
                  token.cancel()
                let tripping = trip()
                let why = failureOf: got.add readAll(sr)
                check "RequestCancelledError" in why
                await tripping
                late = epochTime() - cancelled
            if how != "cancel":
              let why = failureOf: got.add readAll(sr)
              check why.len > 0
              # The bound: one read timeout after the last chunk the system took, which is
              # when the next was asked for. It may take one now and then for a while.
              late = epochTime() - (if how == "deadline": t0 + 0.7
                                    else: max(t0, pulledAt) + 1.0)
          checkpoint route & ", " & how & " took " & $late
          check late < 0.8
          if leg.version == "HTTP/3": check got.startsWith("hi")   # (its first window
          else: check got == "hi"                                  # is echoed)
          check not sr.bodySent
          # On h3 the abort is checked while the connection lives, which re-sends it: the
          # datagram that closes a connection is sent once, and a busy server may drop it.
          let onH3 = leg.version == "HTTP/3"
          if not onH3: await api.close()       # (with the write still blocked on h2)
          await nap(50)
          let other = newApi(leg)
          discard await other.get("/release/" & id)
          check other.cutShort(id)
          await other.close()
          if onH3: await api.close()

    test "a produced body is never sent twice":
      scenario:
        let api = newApi(leg)
        block:                               # the server hangs up after the first bytes,
          let id = fresh()                   # on a connection that was used before
          discard await api.get("/outcome/" & id)
          let why = failureOf:
            let sr = await api.stream(PUT, "/hangup/" & id, body = chunks(200, await nap(1)))
            discard readAll(sr)
          check why.len > 0
          checkpoint "outcome: " & api.outcome(id, "aborted")
          check api.outcome(id, "aborted").startsWith("1 ")
        block:                               # a redirect that keeps the body
          let id = fresh()
          let sr = await api.stream(POST, "/to/307/sink/" & id, body = chunks(3))
          check sr.status == 307
          check sr.headers.get("location") == "/sink/" & id
          await sr.close()
          check api.outcome(id, " ").startsWith("1 ")
        block:                               # the same, answered before any of the body
          # The answer may be in before the producer was asked for anything. The redirect
          # is then followed, and the target gets the body, once and whole.
          let id = fresh()
          var made = 0
          let sr = await api.stream(POST, "/hop/307/sink/" & id, body = chunks(3, inc made))
          if sr.status == 307:
            await sr.close()
            check api.outcome(id, " ").startsWith("1 ")
          else:
            check sr.status == 200
            check readAll(sr) == $wanted(3).len
            check made == 3
            checkpoint "outcome: " & api.outcome(id, "complete")
            check api.outcome(id, "complete").startsWith("2 complete " & $wanted(3).len & " ")
        block:                               # one that drops it is followed
          let id = fresh()
          let sr = await api.stream(POST, "/to/303/sink/" & id, body = chunks(3))
          check sr.status == 200
          check readAll(sr) == "0"
          checkpoint "outcome: " & api.outcome(id, "complete")
          check api.outcome(id, "complete").startsWith("2 ")
        block:                               # a buffered body can be sent again
          let id = fresh()
          let sr = await api.stream(POST, "/to/307/sink/" & id, body = "again")
          check readAll(sr) == "5"
          checkpoint "outcome: " & api.outcome(id, "complete")
          check api.outcome(id, "complete").startsWith("2 complete 5 ")
        await api.close()

    when defined(posix):
      test "exchanges that end badly leave no descriptor behind":
        scenario:
          let api = newApi(leg)
          template answered() =
            ## An h3 endpoint is left alone after two lost connections without an answer.
            block:
              let sr = await api.stream(POST, "/echo/" & fresh(), body = "x")
              check sr.httpVersion == leg.version
              discard readAll(sr)
          template round() =
            answered()
            discard failureOf:
              let sr = await api.stream(GET, "/drop/" & fresh())
              discard readAll(sr)              # (h3 may be retried over TCP)
            answered()
            discard failureOf:
              discard await api.stream(POST, "/drop/" & fresh(), body = chunks(3))
            block:
              let sr = await api.stream(POST, "/early/" & fresh(), body = chunks(50, await nap(1)))
              check sr.httpVersion == leg.version
              discard readAll(sr)
            block:
              let sr = await api.stream(POST, "/echo/" & fresh(), body = chunks(50, await nap(1)))
              await sr.close()
            block:
              let failing = chunks(5):
                if i == 3: raise newException(ValueError, "source broke")
              discard failureOf:
                let sr = await api.stream(POST, "/echo/" & fresh(), body = failing)
                discard readAll(sr)
          round()
          await nap(400)
          let before = openFds()
          for _ in 0 ..< 4: round()
          # The origin accepts and closes its half in its own time, so the count may go up
          # again for a moment. A descriptor that leaked would keep it up.
          var settled = false
          for _ in 0 ..< 150:
            settled = openFds() <= before
            if settled: break
            await nap(20)
          check settled
          await api.close()

    test "a CR/LF in a header is refused before anything is sent":
      scenario:
        let api = newApi(leg)
        let id = fresh()
        let why = failureOf:
          discard await api.stream(POST, "/sink/" & id, body = "x",
                                   headers = initHeaders({"x-a": "b\r\nx-evil: 1"}))
        check "ValueError" in why
        check api.outcome(id, "0 ").startsWith("0 ")
        await api.close()

    test "retry.noReplay sends a request once, and the caller gets the error":
      scenario:
        for (streamed, noReplay) in [(false, true), (true, true), (false, false), (true, false)]:
          # What answers a repeat of an h3 request is another server, which does not count.
          if leg.version == "HTTP/3" and not noReplay: continue
          let api = newApi(leg)
          api.config.retry.limit = 0
          api.config.retry.noReplay = noReplay
          check (await api.get("/early/" & fresh())).body == "early"   # pools a connection
          let id = fresh()
          let why = failureOf:
            if streamed:
              let sr = await api.stream(GET, "/drop/" & id)
              discard readAll(sr)
            else: discard await api.get("/drop/" & id)
          checkpoint "streamed " & $streamed & ", noReplay " & $noReplay & ": " & why
          check why.len > 0
          let sent = if noReplay: "1 " else: "2 "
          check api.outcome(id, sent).startsWith(sent)
          await api.close()

    if leg.version != "HTTP/3":
      # Of these bodies, none fits into the buffers on the way.
      template eachBody(what, body: untyped) =
        block:
          template what: untyped = repeat('x', 12_000_000)
          body
        block:
          template what: untyped = blobs(250, repeat('x', 48 * 1024))
          body

      test "request() returns an answer that is complete before the body has gone out":
        scenario:
          let api = newApi(leg)
          api.config.throwHttpErrors = false
          let other = newApi(leg)
          for (route, want) in [("refuse", "413 no"), ("slam", "413 slam"),
                                ("early", "200 early")]:
            if route == "slam" and leg.version == "HTTP/2": continue
            eachBody(what):
              checkpoint route
              let id = fresh()
              let t0 = epochTime()
              let r = await api.request(POST, "/" & route & "/" & id, body = what)
              check $r.status & " " & r.body == want
              check epochTime() - t0 < 5
              check other.outcome(id, "aborted").startsWith("1 ")
              # Whatever became of that connection, the next request does not suffer.
              check (await api.post("/sink/" & fresh(), body = "after")).body == "5"
              discard await other.get("/release/" & id)
          await other.close()
          await api.close()

      test "request() raises when the early answer is not complete, and sends nothing twice":
        scenario:
          let api = newApi(leg)
          eachBody(what):
            let id = fresh()
            let why = failureOf: discard await api.request(POST, "/half/" & id, body = what)
            check why.len > 0 and "HttpError" notin why
            check api.outcome(id, "aborted").startsWith("1 ")
          await api.close()

      test "request() takes an early answer while its producer is busy":
        if not syncClient:                      # (which does one thing at a time)
          scenario:
            let api = newApi(leg)
            api.config.throwHttpErrors = false
            let id = fresh()
            let t0 = epochTime()
            let body = chunks(3):
              if i == 1: await nap(4_000)
            let r = await api.request(POST, "/refuse/" & id, body = body)
            check r.status == 413 and r.body == "no"
            check epochTime() - t0 < 3
            await api.close()
        else: check true

    if leg.version == "HTTP/2":
      test "a server sends no more ahead than the configured stream window":
        scenario:
          for (window, sent) in [(0, 8 * 1024 * 1024), (100_000, 100_000)]:
            let api = newClient(leg)
            api.config.h2StreamWindow = window
            let id = fresh()
            let sr = await api.stream(GET, "/flood/9000000/" & id)
            await nap(200)                              # room to send more than it may
            let got = newClient(leg).outcome(id, " " & $sent & " ")
            checkpoint "outcome: " & got
            if syncClient and window == 0:              # reads nothing meanwhile, so
              check parseInt(got.split(' ')[2]) <= sent # TCP holds the server up first
            else: check got.split(' ')[2] == $sent
            check readAll(sr).len == 9_000_000          # and all of it, once it is read
            await api.close()

      test "a response larger than a small connection window arrives in full":
        scenario:
          let api = newClient(leg)
          api.config.h2StreamWindow = 16_384
          api.config.h2ConnWindow = 65_535
          check (await api.get("/flood/3000000/" & fresh())).body.len == 3_000_000
          let sr = await api.stream(GET, "/flood/3000000/" & fresh())
          check readAll(sr).len == 3_000_000
          await api.close()

    test "HTTP/2 windows out of bounds are refused before anything is sent":
      scenario:
        for (stream, conn) in [(16_383, 0), (-1, 0), (0x7fff_ffff + 1, 0), (0, 65_534),
                               (0, -1), (0, 0x7fff_ffff + 1)]:
          let api = newClient(leg)
          api.config.h2StreamWindow = stream
          api.config.h2ConnWindow = conn
          let id = fresh()
          let buffered = failureOf: discard await api.get("/early/" & id)
          let streamed = failureOf: discard await api.stream(GET, "/early/" & id)
          check "ValueError" in buffered
          check "ValueError" in streamed
          check newClient(leg).outcome(id, "0 ").startsWith("0 ")
          await api.close()

    when not syncClient:
      test "one token cancels every exchange it was given to":
        scenario:
          let api = newApi(leg)
          let token = newCancelToken()
          var ended = 0
          proc one() {.async.} =
            let idle = chunks(2):                    # nobody but the token ends this
              if i == 1: await nap(8_000)
            let why = failureOf:
              let sr = await api.stream(POST, "/echo/" & fresh(), cancel = token,
                                        body = idle)
              discard readAll(sr)
            if "RequestCancelledError" in why: inc ended
          let all = [one(), one(), one()]
          await nap(200)
          token.cancel()
          for _ in 0 ..< 150:
            if ended == 3: break
            await nap(20)
          check ended == 3
          await api.close()
          for f in all: await f

      if duplexBackend == "chronos":
        test "a cancelled read leaves no hole in the body":
          scenario:
            when duplexBackend == "chronos":
              let api = newApi(leg)
              let other = newApi(leg)
              let id = fresh()
              let sr = await api.stream(GET, "/stall/" & id)
              check (await sr.readChunk()) == "hi"
              let pending = sr.readChunk()
              await nap(20)
              await pending.cancelAndWait()
              for _ in 1 .. 2:             # not "", which is the end of a whole body
                check "a read was cancelled" in readError(sr)
              discard await other.get("/release/" & id)
              check other.outcome(id, "1 ").startsWith("1 ")
              await other.close()
              await api.close()

      if leg.version != "HTTP/3":        # (which delivers to the sink at the end only)
        test "request() feeds its sink while the body is still being produced":
          scenario:
            let api = newApi(leg)
            var got = ""
            let body = chunks(5):          # each chunk waits for the echo of the last
              for _ in 0 ..< 400:
                if got.count(';') >= i: break
                await nap(5)
              if got.count(';') < i: raise newException(IOError, "no echo yet")
            let why = failureOf:
              discard await api.request(POST, "/echo/" & fresh(), initHeaders(), body,
                BodySink(proc(c: string): Future[void] {.async.} = got.add c))
            check why == ""
            check got == wanted(5)
            await api.close()

      test "a producer that will not be stopped holds nothing up":
        scenario:
          let api = newApi(leg)
          api.config.throwHttpErrors = false
          let other = newApi(leg)
          let release = newFuture[string]()
          proc stubborn(): auto =          # one chunk, then nothing, cancelled or not
            var next = 0
            proc(): Future[string] {.async.} =
              inc next
              if next == 1: return "chunk"
              while not release.finished:
                try: await nap(20)
                except CatchableError: discard
              return ""
          template timed(what: string, body: untyped) =
            let t0 = epochTime()
            body
            checkpoint what & " took " & $(epochTime() - t0)
            check epochTime() - t0 < 1.5
          let sr = await api.stream(POST, "/stall/" & fresh(), body = stubborn())
          check (await sr.readChunk()) == "hi"
          timed("close"): await sr.close()
          if leg.version != "HTTP/3":       # (which collects the body first)
            timed("early answer"):
              let r = await api.request(POST, "/refuse/" & fresh(), body = stubborn())
              check r.status == 413 and r.body == "no"
            timed("a timeout"):
              let short = newApi(leg, totalMs = 300)
              let why = failureOf:
                discard await short.request(POST, "/hold/" & fresh(), body = stubborn())
              check "TimeoutError" in why
              await short.close()
          timed("early answer to a stream"):
            let early = await api.stream(POST, "/refuse/" & fresh(), body = stubborn())
            check readAll(early) == "no"
          let open = await api.stream(POST, "/stall/" & fresh(), body = stubborn())
          check (await open.readChunk()) == "hi"
          timed("the client's close"): await api.close()
          release.complete("")
          await nap(50)
          await other.close()

      test "the producer is not asked for more than the server takes":
        scenario:
          let api = newApi(leg)
          let id = fresh()
          let chunk = repeat('x', 64 * 1024)
          var made = 0
          let source = proc(): Future[string] {.async.} =
            if made == 240: return ""
            inc made
            return chunk
          let sr = await api.stream(POST, "/stall/" & id, body = source)
          var size = (await sr.readChunk()).len
          var last = -1
          while last != made:
            last = made
            await nap(150)
          check made < 200                     # of 240, 15 MiB
          discard await api.get("/release/" & id)
          while true:
            let c = await sr.readChunk()
            if c.len == 0: break
            size += c.len
          check size == "hi".len + 240 * chunk.len
          check sr.bodySent
          await api.close()

      test "cancelling aborts a read whose producer is stuck":
        scenario:
          let api = newApi(leg)
          let id = fresh()
          let token = newCancelToken()
          var stuck, producerCancelled = false
          let body = chunks(5):
            if i == 1:
              stuck = true
              try: await nap(8_000)
              except CatchableError:
                producerCancelled = true
                raise
          let sr = await api.stream(POST, "/echo/" & id, cancel = token, body = body)
          check (await sr.readChunk()) == wanted(1)
          let pending = sr.readChunk()
          while not stuck: await nap(1)
          await nap(20)
          let t0 = epochTime()
          token.cancel()
          let why = failureOf: discard await pending
          check "RequestCancelledError" in why
          check epochTime() - t0 < 2.0
          check producerCancelled == (duplexBackend == "chronos")
          check api.cutShort(id)
          await api.close()

      test "an open that times out stops uploading":
        scenario:
          let api = newApi(leg, totalMs = 400)
          let id = fresh()
          var made = 0
          let why = failureOf:
            let body = chunks(100_000):
              inc made
              await nap(5)
            discard await api.stream(POST, "/hold/" & id, body = body)
          check "TimeoutError" in why
          let other = newApi(leg)
          check other.cutShort(id)
          let stoppedAt = made
          await nap(100)
          check made <= stoppedAt + 1
          await other.close()
          await api.close()

      test "a dropped handle stops uploading":
        scenario:
          let api = newApi(leg)
          let id = fresh()
          let made = new(int)
          # The source comes from a proc of its own: a closure made next to the handle
          # would share its environment, and keep the handle alive.
          let body = endless(made)
          proc openAndDrop() {.async.} =
            let sr = await api.stream(POST, "/echo/" & id, body = body)
            discard await sr.readChunk()
          await openAndDrop()
          GC_fullCollect()
          check api.cutShort(id)
          let stoppedAt = made[]
          await nap(60)
          check made[] <= stoppedAt + 1
          await api.close()

      if leg.version == "HTTP/1.1":          # (async twin of the one in test_give_up)
        test "an upload that never began keeps nothing of a dropped handle alive":
          scenario:
            let api = newApi(leg)
            api.config.expectContinueMs = 3_000
            proc openAndDrop() {.async.} =
              var held: StreamResponse           # the producer refers to its own handle
              proc body(): Future[string] {.async.} =
                doAssert held.isNil
                return "x"
              held = await api.stream(POST, "/expect/" & fresh(), body = body)
              doAssert held.status == 417
            for _ in 1 .. 2: await openAndDrop()
            GC_fullCollect()
            await nap(50)
            let before = openFds()
            for _ in 1 .. 12: await openAndDrop()
            GC_fullCollect()
            await nap(50)
            check openFds() <= before + 4        # (it takes a moment)
            await api.close()

      test "handles dropped in the middle of a write are not a crash":
        scenario:
          let api = newApi(leg)
          let chunk = repeat('x', 200_000)
          proc openAndDrop(reads: int) {.async.} =
            let sr = await api.stream(POST, "/echo/" & fresh(), body = blobs(1000, chunk))
            for _ in 0 ..< reads: discard await sr.readChunk()
          for i in 0 ..< 60: await openAndDrop(i mod 4 + 1)
          await nap(50)
          let sr = await api.stream(GET, "/early/" & fresh())
          check readAll(sr) == "early"
          await api.close()

      test "a dropped download is closed, not leaked and not a crash":
        scenario:
          let api = newApi(leg)
          proc openAndDrop() {.async.} =
            let sr = await api.stream(GET, "/stall/" & fresh())
            discard await sr.readChunk()
          for _ in 0 ..< 3:
            await openAndDrop()
            GC_fullCollect()
          let sr = await api.stream(GET, "/early/" & fresh())
          check readAll(sr) == "early"
          await api.close()

      test "uploads side by side do not disturb each other":
        scenario:
          let api = newApi(leg)
          var done = 0
          proc one() {.async.} =
            let sr = await api.stream(POST, "/echo/" & fresh(), body = chunks(20, await nap(1)))
            if readAll(sr) == wanted(20): inc done
          var all: seq[Future[void]]
          for _ in 0 ..< 12: all.add one()
          for f in all: await f
          check done == 12
          await api.close()

      if leg.version != "HTTP/3":           # (which collects an async body first)
        test "request() sends what it has while the producer takes its time":
          scenario:
            let api = newApi(leg)
            let other = newApi(leg)
            let id = fresh()
            var seen = false
            let body = chunks(3):
              if i == 2:
                for _ in 0 ..< 150:
                  seen = other.outcome(id, "pending") == "1 pending " & $wanted(2).len & " "
                  if seen: break
                  await nap(20)
            check (await api.request(POST, "/sink/" & id, body = body)).body == $wanted(3).len
            check seen
            await other.close()
            await api.close()

      if leg.version == "HTTP/2":
        test "request() does not wait for its producer once the server is gone":
          scenario:
            let api = newApi(leg)
            let t0 = epochTime()
            let body = chunks(2):
              if i == 1: await nap(5_000)
            let why = failureOf:
              discard await api.request(POST, "/hangup/" & fresh(), body = body)
            check why.len > 0
            check epochTime() - t0 < 3
            await api.close()

    if leg.version == "HTTP/2" and syncClient:       # (the others stop reading instead)
      test "the answers to a flood of PINGs are not hoarded":
        scenario:
          let api = newApi(leg)
          let why = failureOf:
            let sr = await api.stream(POST, "/pings/" & fresh(), body = chunks(3))
            discard readAll(sr)
          check "control frames" in why
          await api.close()

    if leg.version == "HTTP/1.1":
      test "a server that answers and hangs up is heard":
        # It reads on for a moment before it closes, as RFC 9112 9.6 asks of a server, so
        # the answer always gets through. Without that a reset may overtake an answer
        # that navi has not read yet; one it has read stays good (the next test).
        scenario:
          let api = newApi(leg)
          let sr = await api.stream(POST, "/slam/" & fresh(), body = chunks(3_000, await nap(1)))
          check sr.status == 413
          check readAll(sr) == "slam"
          check not sr.bodySent
          await api.close()

      test "a body the server reset is not counted as sent":
        # The answer is read before the body starts, so no reset can take it away.
        scenario:
          let api = newApi(leg)
          var heard = false
          var made = 0
          let body = chunks(30):
            while not heard and not syncClient: await nap(1)
            # (The sync client looks for an answer after each chunk it is given.)
            await nap(if syncClient and i == 0: 300 else: 5)
            inc made
          let sr = await api.stream(POST, "/cut/" & fresh(), body = body)
          heard = true
          check sr.status == 413
          when not syncClient: await nap(600)     # time to "send" it all
          check readAll(sr) == "cut"
          check not sr.bodySent
          check made < 30
          await api.close()

      if syncClient:
        test "an answer that came while the producer was busy is read before more is sent":
          scenario:
            let api = newApi(leg)
            let id = fresh()
            let sr = await api.stream(POST, "/early/" & id, body = chunks(3, await nap(200)))
            check readAll(sr) == "early"
            check not sr.bodySent
            await sr.close()
            check api.outcome(id, "aborted").startsWith("1 aborted 0 ")
            await api.close()

      # Not promised where the reset may take an unread answer with it: on Windows, and
      # over TLS (about every other time there).
      if not (defined(windows) or leg.base.startsWith("https")):
        test "request() returns the answer of a server that would not read the body":
          scenario:
            let api = newApi(leg)
            let blob = repeat('x', 65_536)
            template answer(what: untyped): string =
              block:
                var got = ""
                try: discard await api.request(POST, "/cut/" & fresh(), body = what)
                except HttpError as e: got = $e.response.status & " " & e.response.body
                except CatchableError as e: got = $e.name & ": " & e.msg
                got
            check answer(blobs(300, blob)) == "413 cut"
            check answer(repeat(blob, 300)) == "413 cut"
            await api.close()

      when not syncClient:       # (which has written the last bytes when it reads the end)
        test "a last write still going out when the response ends counts as sent":
          scenario:
            let api = newApi(leg)
            let id = fresh()
            var ending = false
            let sr = await api.stream(POST, "/lazy/" & id, body = blobs(600, repeat('x', 15_000)),
              trailersAtEnd = proc(): Headers =    # too much for one write
                ending = true
                result = initHeaders()
                for i in 0 ..< 50: result.add("x-" & $i, repeat('t', 8_000)))
            while not ending: await nap(1)         # the server is still well behind
            check readAll(sr) == "early"
            check sr.bodySent
            check api.outcome(id, "complete").startsWith("1 complete 9000000 x-0=")
            await api.close()

      test "a failed upload is not taken for the end of an undelimited response":
        scenario:
          let api = newApi(leg)
          let body = chunks(5):
            await nap(50)                      # the response is well under way by then
            if i == 3: raise newException(ValueError, "source broke")
          let sr = await api.stream(POST, "/raw/" & fresh(), body = body)
          check (await sr.readChunk()).len > 0
          let why = failureOf: discard readAll(sr)
          check why.startsWith("ValueError: source broke")
          await api.close()

      test "an Expect the server refuses leaves the producer untouched":
        scenario:
          let api = newApi(leg)
          api.config.expectContinueMs = 3_000
          var made = 0
          let sr = await api.stream(POST, "/expect/" & fresh(), body = chunks(3, inc made))
          check sr.status == 417
          check readAll(sr) == "no"
          check made == 0
          check not sr.bodySent
          await api.close()

      when not syncClient:       # (which waits for one thing at a time)
        if leg.base.startsWith("http:"):       # (it is the same over TLS)
          test "the read timeout runs from the last chunk the server took":
            scenario:
              let api = newApi(leg, readMs = 2_000)
              let id = fresh()
              let sr = await api.stream(POST, "/stall/" & id,
                                        body = blobs(1, repeat('x', 24_000_000), pauseMs = 200))
              check (await sr.readChunk()) == "hi"
              let t0 = epochTime()
              let why = failureOf: discard await sr.readChunk()
              let took = epochTime() - t0
              checkpoint "took " & $took
              check "timed out" in why
              check took > 1.9
              # 2.2, and some if the system goes on taking bytes for a while, but not a
              # whole second wait (4.0; 6 on Windows, which takes bytes for up to 3 s).
              check took < (when defined(windows): 5.5 else: 3.7)
              discard await newApi(leg).get("/release/" & id)
              await api.close()

      test "a server that takes no more of the body is a timeout, not a cut response (#660)":
        # navi closes the connection then. Over TLS that woke the read before the write had
        # reported why, and the read took it for the server's doing.
        scenario:
          let api = newApi(leg, readMs = 500)
          let id = fresh()
          let sr = await api.stream(POST, "/stall/" & id,
                                    body = blobs(400, repeat('x', 70_000)))
          check (await sr.readChunk()) == "hi"
          for _ in 1 .. 2: check sr.readError.startsWith("TimeoutError: ")
          let why = firstLine(failureOf(block:
            discard await api.post("/stall/" & id, body = blobs(400, repeat('x', 70_000)))))
          check why.startsWith("TimeoutError: ")
          discard await newApi(leg).get("/release/" & id)
          await api.close()

      test "the read timeout does not count the time a server takes over a big chunk":
        scenario:
          let api = newApi(leg, readMs = 1_000)
          let sr = await api.stream(POST, "/slow/" & fresh(),
                                    body = blobs(1, repeat('x', 24_000_000)))
          check readAll(sr) == "24000000"
          await api.close()

      test "a Transfer-Encoding that hides the chunked framing is refused":
        scenario:
          let api = newApi(leg)
          for (value, fine) in [("chunked", true), ("gzip, chunked", true), ("gzip", false),
                                ("identity", false), ("chunked, gzip", false)]:
            let id = fresh()
            checkpoint value
            let why = failureOf:
              let sr = await api.stream(POST, "/sink/" & id, body = chunks(2),
                                        headers = initHeaders({"transfer-encoding": value}))
              check readAll(sr) == $wanted(2).len
            check (why.len == 0) == fine
            if not fine:
              check "ValueError" in why
              check api.outcome(id, "0 ").startsWith("0 ")
          await api.close()

      test "an Expect on a connection that the server closes is sent on a new one":
        scenario:
          let api = newApi(leg)
          check (await api.get("/last/" & fresh())).body == "last"
          api.config.expectContinueMs = 500
          let id = fresh()
          var made = 0
          let sr = await api.stream(PUT, "/sink/" & id, body = chunks(3, inc made))
          check readAll(sr) == $wanted(3).len
          check made == 3
          check sr.bodySent
          check api.outcome(id, "complete").startsWith("1 complete ")
          await api.close()

      test "the read timeout does not count the time a producer takes":
        scenario:
          let api = newApi(leg, readMs = 250)
          let sr = await api.stream(POST, "/sink/" & fresh(), body = chunks(4, await nap(100)))
          check readAll(sr) == $wanted(4).len
          # A server that keeps silent once it has the whole body is timed out.
          let why = failureOf:
            let held = await api.stream(POST, "/hold/" & fresh(), body = chunks(2))
            discard readAll(held)
          check "TimeoutError" in why
          await api.close()

proc runLegs() =
  # tests/interop/http3/run.sh runs this same program against duplex_server.py.
  let h3Origin = getEnv("NAVI_DUPLEX_H3")
  if h3Origin.len > 0:
    duplexSpec(Leg(name: "h3", base: h3Origin, http: {H1, H3}, version: "HTTP/3"))
    return
  duplexSpec(Leg(name: "http/1.1", base: startOrigin(tls = false).url(""), http: {H1},
                 version: "HTTP/1.1"))
  when not defined(windows):
    let origin = startOrigin(tls = true)
    duplexSpec(Leg(name: "http/1.1 over TLS", base: origin.url(""), http: {H1},
                   version: "HTTP/1.1"))
    duplexSpec(Leg(name: "h2", base: origin.url(""), http: {H1, H2}, version: "HTTP/2"))
