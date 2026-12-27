## Shared spec: sends that wait for the peer, and requests that are given up. Instantiated
## by test_give_up_async.nim and test_give_up_chronos.nim, which import their own client
## and define `backendName`, `pause(ms)` and `within(fut, ms)` (whether `fut` finished in
## time).

const big = 32 shl 20         ## more than any kernel buffers

proc config(read = 0, total = 0): NaviConfig =
  result = initNaviConfig()
  result.timeouts = default(typeof(result.timeouts))
  result.timeouts.read = read
  result.timeouts.total = total
  result.retry.limit = 0

template waitUntil(cond: untyped): bool =
  block:
    var ok = false
    for _ in 1 .. 1000:
      ok = cond
      if ok: break
      pause(5)
    ok

template failure(fut: untyped): ref CatchableError =
  block:
    var e: ref CatchableError
    try:
      when compiles((discard waitFor fut)): discard waitFor fut
      else: waitFor fut
    except CatchableError as err: e = err
    e

proc producer(pulls: ref int): AsyncBodyProducer =
  ## A body without end.
  result = proc(): Future[string] {.async.} =
    inc pulls[]
    return repeat('x', 1 shl 16)

proc readAll(stream: StreamResponse, got: ref string, drained: bool) {.async.} =
  if drained:
    let sink: BodySink = proc(data: string): Future[void] {.async.} = got[].add data
    await stream.drain(sink)
  else:
    while true: got[].add await stream.readChunk()

proc url(p: ReaderPeer, scheme = "http"): string =
  scheme & "://127.0.0.1:" & $p.port & "/"

suite "waiting for a peer that is slow, " & backendName:
  when defined(linux):
    # Elsewhere the peer's kernel takes all of it at once, whatever its buffer is set
    # to (macOS), or ours does not say how much was taken.
    test "timeouts.read should not end an upload that the peer is still taking":
      # The whole body fits in the kernel's buffers, so for most of the time nothing is
      # left to write and the client is reading.
      let peer = startReader(rkSlow, chunk = 2048,
                             reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
      let api = newNavi(config(read = 800))
      let res = waitFor api.post(peer.url, body = repeat('x', 200_000))
      check res.status == 200
      check peer.received == 200_000
      waitFor api.close()
      peer.stop()

  test "timeouts.read should notice a silent WebSocket peer however much is sent":
    let peer = startReader(rkWs)
    let api = newNavi(config(read = 500))
    let ws = waitFor api.websocket(peer.url("ws"))
    let start = getMonoTime()
    proc ms(): int64 = (getMonoTime() - start).inMilliseconds
    let receiving = ws.receive()
    while not receiving.finished and ms() < 3000:
      waitFor ws.ping("are you there")
      pause(50)
    check ms() in 400'i64 .. 2500'i64
    check failure(receiving) of naviresp.TimeoutError
    waitFor ws.close()
    waitFor api.close()
    peer.stop()

  test "a send on a connection the peer has reset should fail":
    let peer = startReader(rkWsReset)
    let api = newNavi(config())
    let ws = waitFor api.websocket(peer.url("ws"))
    peer.release()
    check waitUntil peer.over
    pause(100)
    check failure(ws.ping()) != nil
    waitFor ws.close()
    waitFor api.close()
    peer.stop()

suite "giving up, " & backendName:
  test "close should not wait for a WebSocket send the peer does not take":
    let peer = startReader(rkWsDeaf)
    let api = newNavi(config())
    let ws = waitFor api.websocket(peer.url("ws"))
    let sending = ws.send(repeat('x', big))
    pause(100)
    check not sending.finished
    let closing = ws.close()
    check within(closing, 8000)
    check within(sending, 1000)
    check failure(sending) != nil
    waitFor api.close()
    peer.stop()

  test "an upload that has timed out or was cancelled should not go on":
    for viaToken in [false, true]:
      for streamed in [false, true]:
        for middleware in [false, true]:
          checkpoint "token " & $viaToken & ", streamed " & $streamed &
                     ", middleware " & $middleware
          let peer = startReader(rkDeaf)
          var cfg = config(total = if viaToken: 0 else: 300)
          if middleware:
            cfg.middleware.add NaviMiddleware(proc(ctx: NaviContext) {.async.} =
              let r = ctx.req                  # a middleware may build a new request
              ctx.req = Request(verb: r.verb, url: r.url, headers: r.headers,
                                body: r.body, bodyStream: r.bodyStream)
              await ctx.next())
          let api = newNavi(cfg)
          let token = newCancelToken()
          let pulls = new(int)
          let sending =
            if streamed: api.post(peer.url, body = producer(pulls), cancel = token)
            else: api.post(peer.url, body = repeat('x', big), cancel = token)
          pause(300)
          if viaToken: token.cancel()
          check within(sending, 3000)
          let e = failure(sending)
          if viaToken: check e of RequestCancelledError
          else: check e of naviresp.TimeoutError
          pause(50)
          let before = pulls[]
          peer.release()                       # now it would take all of it
          check waitUntil peer.over            # the client has hung up
          check peer.received < big
          check pulls[] == before
          waitFor api.close()
          peer.stop()

  test "an attempt that has timed out should not go on either":
    let peer = startReader(rkDeaf)
    var cfg = config()
    cfg.timeouts.attempt = 300
    let api = newNavi(cfg)
    check failure(api.post(peer.url, body = repeat('x', big))) of naviresp.TimeoutError
    peer.release()
    check waitUntil peer.over
    check peer.received < big
    waitFor api.close()
    peer.stop()

  test "opens that were given up should hang up":
    for kind in ["stream", "cancelled stream", "sse", "ws"]:
      checkpoint kind
      let peer = startReader(rkDeaf)
      let api = newNavi(config(total = if kind in ["stream", "ws"]: 300 else: 0))
      let token = newCancelToken()
      var e: ref CatchableError
      case kind
      of "stream": e = failure(api.stream(GET, peer.url))
      of "cancelled stream":
        let opening = api.stream(GET, peer.url, cancel = token)
        pause(200)
        token.cancel()
        e = failure(opening)
      of "sse": e = failure(api.sse(peer.url, idleTimeoutMs = 300))
      else: e = failure(api.websocket(peer.url("ws")))
      check e != nil
      peer.release()
      check waitUntil peer.over
      waitFor api.close()
      peer.stop()

  test "a body read should end with the budget or the token, and hang up":
    for viaToken in [false, true]:
      for drained in [false, true]:
        checkpoint "token " & $viaToken & ", drained " & $drained
        let peer = startReader(rkSlow, reply = "HTTP/1.1 200 OK\r\n" &
                               "Content-Length: 1000\r\n\r\nsome")
        let api = newNavi(config(total = if viaToken: 0 else: 400))
        let token = newCancelToken()
        let stream = waitFor api.stream(GET, peer.url, cancel = token)
        let got = new(string)
        let reading = stream.readAll(got, drained)
        pause(100)
        if viaToken: token.cancel()
        check within(reading, 3000)
        let e = failure(reading)
        if viaToken: check e of RequestCancelledError
        else: check e of naviresp.TimeoutError
        check got[] == "some"
        check waitUntil peer.over
        waitFor api.close()
        peer.stop()

  test "drain should not start on a budget that is spent":
    let peer = startReader(rkSlow, reply = "HTTP/1.1 200 OK\r\n" &
                           "Content-Length: 1000\r\n\r\nsome")
    let api = newNavi(config(total = 300))
    let stream = waitFor api.stream(GET, peer.url)
    pause(400)
    let reading = stream.readAll(new(string), drained = true)
    check within(reading, 3000)
    check failure(reading) of naviresp.TimeoutError
    check waitUntil peer.over
    waitFor api.close()
    peer.stop()

  test "an event stream should end with its token":
    let peer = startReader(rkSlow, reply = "HTTP/1.1 200 OK\r\n" &
                           "Content-Type: text/event-stream\r\n\r\ndata: one\n\n")
    let api = newNavi(config())
    let token = newCancelToken()
    let events = waitFor api.sse(peer.url, cancel = token)
    check (waitFor events.next()).get.data == "one"
    let next = events.next()
    pause(100)
    token.cancel()
    check within(next, 3000)
    check failure(next) of RequestCancelledError
    check waitUntil peer.over
    waitFor events.close()
    waitFor api.close()
    peer.stop()

  test "a token should cancel every request it was given to":
    let first = startReader(rkDeaf)
    let second = startReader(rkDeaf)
    let api = newNavi(config())
    let token = newCancelToken()
    let a = api.get(first.url, cancel = token)
    let b = api.get(second.url, cancel = token)
    pause(100)
    token.cancel()
    check within(a, 3000)
    check within(b, 3000)
    check failure(a) of RequestCancelledError
    check failure(b) of RequestCancelledError
    waitFor api.close()
    first.stop()
    second.stop()

  test "one request should not take the others that share its connect with it":
    for whoCancels in 0 .. 2:                  # 0 is the one that started the connect
      checkpoint "request " & $whoCancels
      # The connect waits for the proxy, whose refusal is what the others are to see.
      let gate = startGate("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
      var cfg = config()
      cfg.proxy = "http://127.0.0.1:" & $gate.port
      let api = newNavi(cfg)
      var tokens: array[3, CancelToken]
      var requests: seq[Future[naviresp.Response]]
      for t in tokens.mitems:
        t = newCancelToken()
        requests.add api.get("https://target.invalid/", cancel = t)
      check waitUntil gate.holding
      tokens[whoCancels].cancel()
      check within(requests[whoCancels], 3000)
      check failure(requests[whoCancels]) of RequestCancelledError
      pause(50)
      for i, request in requests:
        if i != whoCancels: check not request.finished
      gate.release()
      for i, request in requests:
        if i == whoCancels: continue
        check within(request, 3000)
        let e = failure(request)
        check e != nil and "502" in e.msg
      check gate.finish().gone
      waitFor api.close()

  test "a shared connect that nobody waits for any more should be given up":
    let gate = startGate("HTTP/1.1 200 OK\r\n\r\n")
    var cfg = config()
    cfg.proxy = "http://127.0.0.1:" & $gate.port
    let api = newNavi(cfg)
    let token = newCancelToken()
    let a = api.get("https://target.invalid/", cancel = token)
    let b = api.stream(GET, "https://target.invalid/", cancel = token)
    check waitUntil gate.holding
    token.cancel()
    check failure(a) of RequestCancelledError
    check failure(b) of RequestCancelledError
    let (gone, extra) = gate.finish()
    check gone
    check extra == 0                           # no ClientHello
    waitFor api.close()

  test "a connect should leave nothing behind that only a cycle collector frees":
    # `--mm:arc` has none, so whatever is in a cycle stays for good.
    let listener = listenAnywhere()
    let port = awaitPort()                     # so that the next peer's is not this one
    let api = newNavi(config())
    let token = newCancelToken()
    proc connects(n: int) =
      for _ in 1 .. n:
        let conn = waitFor be.connect("127.0.0.1", port, false, api.config.tls,
                                      ProxyTarget(), abort = token)
        var peer: Socket
        listener.accept(peer)
        be.closeSync(conn)
        peer.close()
        pause(1)
    when declared(GC_disableOrc): GC_disableOrc()
    connects(50)                               # fills whatever is cached
    let before = getOccupiedMem()
    connects(200)
    let grown = getOccupiedMem() - before
    when declared(GC_enableOrc): GC_enableOrc()
    check grown < 200 * 200                    # one environment takes more
    listener.close()
    waitFor api.close()

template bothDue(opening: untyped) =
  ## Keep the event loop from noticing the answer (sent after 60 ms) before the timer
  ## (100 ms) is due as well, as a busy application does.
  pause(30)
  os.sleep(150)
  check within(opening, 3000)

suite "answers that come with the timeout, " & backendName:
  test "an upload that was stopped should not report the end of its body":
    # That would tell the server that what it has got so far is all of it. The stream is
    # reset right after the stop, as a rule, but not when a token trips in the few steps of
    # the event loop between the response headers and the handle.
    for early in [false, true]:
      let gate = newFuture[string]("test.gate")
      proc waiting(on: Future[string]): AsyncBodyProducer =
        result = proc(): Future[string] {.async.} = return await on
      let up = newUpload(Request(), StreamSource(producer: waiting(gate)))
      if early: up.stop()
      let pull = up.nextChunk()
      if not early: up.stop()
      if not gate.finished: gate.complete("")
      check within(pull, 1000)
      check failure(pull) != nil

  test "a connection that was given up should not serve the next request":
    for perAttempt in [false, true]:
      for reused in [false, true]:
        checkpoint "per attempt " & $perAttempt & ", reused " & $reused
        let peer = startLate()
        let api = newNavi(config())
        if reused: discard waitFor api.get(peer.url("/0/ok"))
        if perAttempt: api.config.timeouts.attempt = 100
        else: api.config.timeouts.total = 100
        let first = api.get(peer.url("/60/ok"))
        bothDue(first)
        let given = failure(first) != nil      # either is right: the answer or the timeout
        pause(20)
        if not reused: check api.cookies.len == ord(not given)
        api.config.timeouts = config().timeouts
        # Not a method that may be sent again.
        check failure(api.post(peer.url("/0/ok"), body = "x")) == nil
        waitFor api.close()
        check waitUntil(not peer.connected)
        peer.stop()

  test "what was opened should be the caller's or closed":
    for i in 1 .. 5:
      for kind in ["part", "ws"]:
        checkpoint kind
        let peer = startLate()
        let api = newNavi(config(total = 100))
        if kind == "part":
          let opening = api.stream(GET, peer.url("/60/part"))
          bothDue(opening)
          let given = failure(opening) != nil
          if not given: waitFor opening.read.close()
          check waitUntil(not peer.connected)
          check api.cookies.len == ord(not given)
        else:
          let opening = api.websocket(peer.url("/60/ws", "ws"))
          bothDue(opening)
          if failure(opening) == nil: waitFor opening.read.close()
        check waitUntil(not peer.connected)
        waitFor api.close()
        peer.stop()

type Loop = ref object
  me: Loop
  stream: StreamResponse
  socket: WebSocket

suite "handles that nobody closes, " & backendName:
  test "drain on a token that was tripped already should hang up":
    let peer = startLate()
    let api = newNavi(config())
    let token = newCancelToken()
    let stream = waitFor api.stream(GET, peer.url("/0/part"), cancel = token)
    token.cancel()
    check failure(stream.readAll(new(string), drained = true)) of RequestCancelledError
    check waitUntil(not peer.connected)
    waitFor api.close()
    peer.stop()

  test "one that is dropped should hang up":
    let peer = startLate()
    let api = newNavi(config())
    proc lose(kind: string) =
      if kind == "ws": discard waitFor api.websocket(peer.url("/0/ws", "ws"))
      else: discard waitFor api.stream(GET, peer.url("/0/part"))
    for kind in ["part", "ws"]:
      checkpoint kind
      lose(kind)
      check waitUntil(not peer.connected)
    waitFor api.close()
    peer.stop()

  when defined(gcOrc):
    test "one that the cycle collector finds should hang up":
      # It frees a cycle in any order, so what a destructor refers to may be gone.
      let peer = startLate()
      let api = newNavi(config())
      proc lose(kind: string) =
        let l = Loop()
        l.me = l
        if kind == "ws": l.socket = waitFor api.websocket(peer.url("/0/ws", "ws"))
        else: l.stream = waitFor api.stream(GET, peer.url("/0/part"))
      for kind in ["part", "ws", "part", "ws"]:
        checkpoint kind
        lose(kind)
        check peer.connected
        GC_fullCollect()
        check waitUntil(not peer.connected)
      waitFor api.close()
      peer.stop()
