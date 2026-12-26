## What becomes of an h3 stream, upload, WebSocket or connection that somebody lets go of:
## handles that nobody closes, answers that come with the timeout, requests cancelled beside
## others on the same connection, streams the server resets, and a client that is closed.
## The h3 twin of tests/give_up_spec.nim. Built by run.sh with -d:useSync, -d:useAsync or
## -d:useChronos, under orc and arc, against handles_origin.py on NAVI_H3_HANDLES_PORT.
import std/[importutils, monotimes, options, os, strutils]
from std/posix import kill, Pid, SIGCONT, SIGSTOP
from std/times import inMilliseconds
when defined(useAsync):
  import navi/asyncdispatch
elif defined(useChronos):
  import navi/chronos
else:
  import navi
import navi/core/[altsvc, cancel]
import navi/core/response as naviresp
from navi/backend/quic import QuicError, QuicSubmittedError

const isSync = not defined(useAsync) and not defined(useChronos)
let port = parseInt(getEnv("NAVI_H3_HANDLES_PORT"))
let origin = "https://localhost:" & $port
let twoWay = "https://localhost:" & $(port + 1)    # over TCP as well

proc seen(what: string): int = readFile(getEnv("NAVI_H3_HANDLES_LOG")).count(what & "\n")

when isSync:
  proc pause(ms: int) = os.sleep(ms)
  template now(x: untyped): untyped = x
elif defined(useChronos):
  proc pause(ms: int) = waitFor sleepAsync(chronos.milliseconds(ms))
  template now(x: untyped): untyped = waitFor x
else:
  proc pause(ms: int) = waitFor sleepAsync(ms)
  template now(x: untyped): untyped = waitFor x

template waitUntil(cond: untyped, ms = 5000): bool =
  block:
    var ok = false
    for _ in 1 .. ms div 10:
      ok = cond
      if ok: break
      pause(10)
    ok

proc client(total = 0, http = {H1, H2, H3}, read = 0): Navi =
  ## One that knows the origin's h3 endpoint. Nothing listens on the TCP port of `origin`,
  ## so that falling back to h2 shows as an error.
  var cfg = initNaviConfig()
  cfg.tls.caFile = getEnv("NAVI_H3_CA")
  cfg.http = http
  cfg.retry.limit = 0
  cfg.timeouts = default(typeof(cfg.timeouts))
  cfg.timeouts.total = total
  cfg.timeouts.read = read
  result = newNavi(cfg)
  privateAccess(typeof(result[]))
  for p in [port, port + 1]:
    result.altSvc.record("https", "localhost", p, "h3=\":" & $port & "\"; ma=600")

proc served(api: Navi, path: string) =
  let r = now api.get(origin & path)
  doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok"), $r.httpVersion & " " & r.body

proc openFds(): int =
  for _ in walkDir("/proc/self/fd"): inc result

var asked = 0
  ## How often a producer of `endless` was asked for a chunk.

when isSync:
  proc endless(token: CancelToken = nil): BodyProducer =
    ## A request body without an end. It trips `token` with the third chunk.
    var n = 0
    result = proc(): string =
      inc asked
      inc n
      if n == 3 and token != nil: token.cancel()
      pause(5)
      repeat('y', 1000)
else:
  proc endless(token: CancelToken = nil): AsyncBodyProducer =
    var n = 0
    result = proc(): Future[string] {.async.} =
      inc asked
      inc n
      if n == 3 and token != nil: token.cancel()
      when defined(useChronos): await sleepAsync(chronos.milliseconds(5))
      else: await sleepAsync(5)
      return repeat('y', 1000)

proc assertNotAsked(what: string) =
  let before = asked
  pause(60)
  doAssert asked == before, what & ": the producer is still asked for more"

type
  Kind = enum kStream = "part", kUpload = "upload", kSse = "sse", kSocket = "ws"
  Loop = ref object
    me: Loop
    stream: StreamResponse
    events: typeof(now default(Navi).sse(""))
    socket: WebSocket

proc open(l: Loop, api: Navi, kind: Kind) =
  let path = "/0/" & $kind
  case kind
  of kStream:
    l.stream = now api.stream.get(origin & path)
    doAssert l.stream.httpVersion == "HTTP/3"
  of kUpload:
    let before = asked
    l.stream = now api.stream(POST, origin & path, body = endless())
    doAssert l.stream.httpVersion == "HTTP/3"
    doAssert waitUntil(asked > before), "no upload"
  of kSse:
    l.events = now api.sse(origin & path)
    doAssert l.events.httpVersion == "HTTP/3"
  of kSocket: l.socket = now api.websocket(origin.replace("https", "wss") & path)

proc clientFor(kind: Kind): Navi =
  client(http = (if kind == kSocket: {H3} else: {H1, H2, H3}))

proc lose(api: Navi, kind: Kind, cycle = false) =
  let l = Loop()
  if cycle: l.me = l
  l.open(api, kind)

proc testDropped() =
  for cycle in [false, true]:
    if cycle and not defined(gcOrc): continue
    for kind in Kind:
      let api = clientFor(kind)
      for _ in 1 .. 2:
        let before = seen("gone /0/" & $kind)
        api.lose(kind, cycle)
        if cycle:
          doAssert seen("gone /0/" & $kind) == before
          GC_fullCollect()
        doAssert waitUntil(seen("gone /0/" & $kind) == before + 1), $kind & " lives on"
        assertNotAsked($kind)
      if kind != kSocket: api.served("/0/ok")      # on the same connection
      now api.close()
  echo "a dropped handle ended its stream"

proc testDroppedLate() =
  ## The client, and the connection with it, is gone before the handle is.
  let fds = openFds()
  for kind in Kind:
    block:
      let api = clientFor(kind)
      let l = Loop()
      l.open(api, kind)
      now api.close()
      assertNotAsked($kind)
    if defined(gcOrc): GC_fullCollect()
    pause(200)
  doAssert waitUntil(openFds() <= fds), "descriptors: " & $fds & ", then " & $openFds()
  echo "a handle dropped after its client did no harm"

when not isSync:
  proc failure[T](fut: Future[T], ms = 5000): ref CatchableError =
    doAssert waitUntil(fut.finished, ms), "still running"
    try:
      when T is void: waitFor fut
      else: discard waitFor fut
    except CatchableError as e: return e

  proc must[E](e: ref CatchableError, want: typedesc[E], what: string) =
    doAssert e != nil, what & ": it succeeded"
    doAssert e of E, what & ": " & $e.name & ": " & e.msg

  proc testCloseClient() =
    for kind in Kind:                              # opened before the close
      if kind == kSocket: continue
      let api = client()
      let l = Loop()
      l.open(api, kind)
      if kind in {kStream, kUpload}:
        doAssert (waitFor l.stream.readChunk()).len > 0
        let reading = l.stream.readChunk()
        pause(50)
        waitFor api.close()
        failure(reading).must(ClientClosedError, "reading a stream")
        assertNotAsked("a closed client")
      else:
        doAssert (waitFor l.events.next()).isSome
        let reading = l.events.next()
        pause(50)
        waitFor api.close()
        doAssert waitUntil(reading.finished), "the event stream goes on"
        discard failure(reading)
    for coldly in [false, true]:                   # requests waiting for the answer
      let api = client()
      if not coldly: api.served("/0/ok")
      let getting = api.get(origin & "/silent")
      let posting = api.post(origin & "/silent", body = "x")
      let opening = api.stream.get(origin & "/silent")
      let uploading = api.stream(POST, origin & "/silent", body = endless())
      if not coldly: pause(200)
      waitFor api.close()
      failure(getting).must(ClientClosedError, "GET")
      failure(posting).must(ClientClosedError, "POST")
      failure(opening).must(ClientClosedError, "stream()")
      failure(uploading).must(ClientClosedError, "stream() with a body")
      assertNotAsked("a closed client")
    doAssert waitUntil(seen("left") == seen("joined")), "a connection stays"
    echo "closing the client ended its requests with ClientClosedError"

  proc testBystanders() =
    # One stream that is reset, or many that are cancelled, are nobody else's business.
    # Every cancelled stream has to end at the origin too, which counts them (RFC 9000 4.6).
    let api = client()
    api.served("/0/ok")
    let connections = seen("joined")
    let (opened, gone) = (seen("open /silent"), seen("gone /silent"))
    let other = api.post(origin & "/1500/ok", body = "x")
    pause(50)
    failure(api.post(origin & "/0/reset", body = "x")).must(QuicSubmittedError, "a reset")
    failure(api.stream(POST, origin & "/50/reset", body = endless())).must(
      QuicSubmittedError, "a reset during the upload")
    assertNotAsked("a stream that was reset")
    doAssert not other.finished or failure(other) == nil, "ended with the stream reset"
    for _ in 1 .. 8:
      let token = newCancelToken()
      var given: seq[Future[Response]]
      var streams: seq[Future[StreamResponse]]
      for _ in 1 .. 20:
        given.add api.get(origin & "/silent", cancel = token)
        streams.add api.stream.get(origin & "/silent", cancel = token)
        streams.add api.stream(POST, origin & "/silent", body = endless(), cancel = token)
      pause(30)
      token.cancel()
      for f in given: failure(f).must(RequestCancelledError, "a cancelled request")
      for f in streams: failure(f).must(RequestCancelledError, "a cancelled stream()")
      assertNotAsked("a cancelled stream()")
      pause(30)
    doAssert failure(other) == nil, "a request nobody cancelled failed"
    doAssert other.read.httpVersion == "HTTP/3"
    api.served("/0/ok")
    doAssert seen("joined") == connections, "the connection was replaced"
    doAssert seen("open /silent") - opened >= 100
    doAssert waitUntil(seen("gone /silent") - gone == seen("open /silent") - opened),
      "a cancelled stream goes on"
    waitFor api.close()
    echo "requests on the same connection were left alone"

  proc testDyingConnection() =
    # A request that nobody cancelled must not say that somebody did, and one that may
    # have been processed must not be sent again unless that is harmless.
    let api = client()
    api.served("/0/ok")
    let token = newCancelToken()                   # never tripped
    let posts = seen("POST /300/ok")
    let connections = seen("joined")
    let posting = api.post(origin & "/300/ok", body = "x", cancel = token)
    let opening = api.stream(POST, origin & "/300/ok", cancel = token)
    let uploading = api.stream(POST, origin & "/300/ok", body = endless(), cancel = token)
    pause(50)
    discard failure(api.post(origin & "/0/die", body = "x"))
    failure(posting).must(QuicSubmittedError, "POST")
    failure(opening).must(QuicSubmittedError, "stream()")
    failure(uploading).must(QuicSubmittedError, "stream() with a body")
    assertNotAsked("a dead connection")
    doAssert seen("POST /300/ok") == posts + 3
    api.served("/0/ok")                               # opens the next connection
    doAssert seen("joined") == connections + 1
    waitFor api.close()
    echo "a dying connection was not mistaken for a cancellation"

  template bothDue(opening: untyped) =
    ## As in give_up_spec: the answer (after 60 ms) and the timer (100 ms) are both due
    ## when the event loop looks again.
    pause(30)
    os.sleep(150)
    doAssert waitUntil(opening.finished, 3000)

  proc testGoaway() =
    # The connection gets no new request, and is closed once the last one is done.
    for closing in [false, true]:
      doAssert waitUntil(seen("left") == seen("joined"))
      let api = client()
      api.served("/0/ok")
      let (connections, ended) = (seen("joined"), seen("left"))
      let running = api.post(origin & (if closing: "/silent" else: "/700/ok"), body = "x")
      let part = waitFor api.stream.get(origin & "/0/part")
      doAssert (waitFor part.readChunk()).len > 0
      pause(50)
      api.served("/0/goaway")
      pause(100)
      for _ in 1 .. 2: api.served("/0/ok")
      doAssert seen("joined") == connections + 1, "not on one new connection"
      doAssert not running.finished
      if closing:
        let reading = part.readChunk()
        waitFor api.close()
        failure(running).must(ClientClosedError, "a request on the old connection")
        failure(reading).must(ClientClosedError, "a read on the old connection")
        doAssert waitUntil(seen("left") == ended + 2), "a connection stays"
      else:
        doAssert failure(running) == nil, "the running request failed"
        doAssert running.read.httpVersion == "HTTP/3"
        doAssert seen("left") == ended, "closed under a stream that is being read"
        waitFor part.close()
        doAssert waitUntil(seen("left") == ended + 1), "the old connection stays"
        api.served("/0/ok")
        doAssert seen("joined") == connections + 1
        waitFor api.close()
    echo "a connection with a GOAWAY finished what it had"

  proc testBothDue() =
    for i in 1 .. 5:
      for kind in Kind:
        if kind == kSse: continue                  # opened by `stream`
        let api = clientFor(kind)
        if kind != kSocket: api.served("/0/ok")
        api.config.timeouts.total = 100
        let path = "/60/" & $kind
        let gone = seen("gone " & path)
        let opened = seen("open " & path)
        if kind == kSocket:
          let opening = api.websocket(origin.replace("https", "wss") & path)
          bothDue(opening)
          if failure(opening) == nil: waitFor opening.read.close()
        else:
          let opening = if kind == kStream: api.stream.get(origin & path)
                        else: api.stream(POST, origin & path, body = endless())
          bothDue(opening)
          if failure(opening) == nil: waitFor opening.read.close()
        # Everything that got to the origin is over there, with the client still open.
        doAssert waitUntil(seen("gone " & path) - gone == seen("open " & path) - opened),
          $kind & " was lost"
        waitFor api.close()
    echo "what opened as the timeout fired was not lost"

  proc testStuckSink() =
    for viaToken in [false, true]:
      let api = client()
      api.served("/0/ok")
      let token = newCancelToken()
      if not viaToken: api.config.timeouts.total = 500
      let stream = waitFor api.stream.get(origin & "/0/part", cancel = token)
      let gone = seen("gone /0/part")
      let never = newFuture[void]("sink")
      var got = 0
      let counter = addr got
      let draining = stream.drain(proc(data: string): Future[void] {.async.} =
        inc counter[]
        await never)
      doAssert waitUntil(got == 1)
      let t0 = getMonoTime()
      if viaToken: token.cancel()
      let e = failure(draining, 3000)
      if viaToken: e.must(RequestCancelledError, "drain")
      else: e.must(naviresp.TimeoutError, "drain")
      doAssert (getMonoTime() - t0).inMilliseconds < 2000
      doAssert waitUntil(seen("gone /0/part") == gone + 1), "the stream goes on"
      api.config.timeouts.total = 0
      api.served("/0/ok")
      waitFor api.close()
    echo "drain was given up while its sink was busy"

proc testTrippedToken() =
  let api = client()
  let token = newCancelToken()
  let stream = now api.stream.get(origin & "/0/part", cancel = token)
  let gone = seen("gone /0/part")
  token.cancel()
  try:
    when isSync: stream.drain(proc(data: string) = discard)
    else: waitFor stream.drain(proc(data: string): Future[void] {.async.} = discard)
    doAssert false, "it was drained"
  except RequestCancelledError: discard
  doAssert waitUntil(seen("gone /0/part") == gone + 1), "the stream goes on"
  now api.close()
  echo "drain on a token tripped before hung up"

proc testUploadGivenUp() =
  ## `total` and a token end an upload that the server never answers, and one whose
  ## response has begun.
  for path in ["/silent", "/0/upload"]:
    for viaToken in [false, true]:
      let api = client(total = if viaToken: 0 else: 400)
      let gone = seen("gone " & path)
      let token = newCancelToken()
      let t0 = getMonoTime()
      var why = ""
      try:
        let s = now api.stream(POST, origin & path, cancel = token,
                               body = endless(if viaToken: token else: nil))
        while (now s.readChunk()).len > 0: discard
      except RequestCancelledError: why = "token"
      except naviresp.TimeoutError: why = "total"
      let ms = (getMonoTime() - t0).inMilliseconds
      doAssert why == (if viaToken: "token" else: "total"), path & ": " & why
      doAssert ms < 1500 and (viaToken or ms >= 390), path & ": " & $ms & " ms"
      assertNotAsked(path)
      doAssert waitUntil(seen("gone " & path) == gone + 1), "the stream goes on"
      now api.close()
  echo "an upload was given up in time"

proc testIdleEnd() =
  # A request must not go to a connection that the server closed or gave up, of which the
  # sync client hears only then: a POST could not be repeated.
  for path in ["/0/bye", "/0/goaway"]:
    let api = client()
    api.served("/0/ok")
    let connections = seen("joined")
    api.served(path)
    pause(200)
    let r = now api.post(origin & "/0/ok", body = "x")
    doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok"), r.httpVersion & " " & r.body
    doAssert seen("joined") == connections + 1, path & ": the connection was used again"
    api.served("/0/ok")
    doAssert seen("joined") == connections + 1
    now api.close()
  echo "an idle connection that was over was not used"

template timed(body: untyped): int64 =
  block:
    let t0 = getMonoTime()
    body
    (getMonoTime() - t0).inMilliseconds

proc testReadTimeout() =
  ## `timeouts.read` is for a server that does nothing, not for one that has the body to
  ## wait for.
  const readMs = 500
  let api = client(read = readMs)
  api.served("/0/ok")
  let connections = seen("joined")
  let gone = seen("gone /silent")
  template mustTimeOut(what: string, body: untyped) =
    var failed = ""
    let ms = timed:
      try: body
      except naviresp.TimeoutError as e: failed = e.msg
    doAssert "read timed out" in failed, what & ": " & failed
    doAssert ms in readMs - 10 .. 1200, what & ": " & $ms & " ms"
  mustTimeOut("GET"): discard now api.get(origin & "/silent")
  mustTimeOut("POST"): discard now api.post(origin & "/silent", body = "x")
  mustTimeOut("stream()"): discard now api.stream.get(origin & "/silent")
  let s = now api.stream.get(origin & "/0/part")
  doAssert (now s.readChunk()).len > 0
  pause(readMs + 200)                              # nobody waits: that is no timeout
  mustTimeOut("a read"): discard now s.readChunk()
  doAssert waitUntil(seen("gone /silent") == gone + 3), "a stream goes on"
  for pauses in [@[100, 100, 100, 100, 100, 100, 100, 100, 0], @[readMs + 300, 0]]:
    let left = new seq[int]
    left[] = pauses
    template next(): string =
      if left[].len == 0: ""
      else:
        nap(left[].pop)
        "chunk"
    when isSync:
      template nap(ms: int) = pause(ms)
      let body = BodyProducer(proc(): string = next())
    else:
      template nap(ms: int) =
        when defined(useChronos): await sleepAsync(chronos.milliseconds(ms))
        else: await sleepAsync(ms)
      let body = AsyncBodyProducer(proc(): Future[string] {.async.} = return next())
    let r = now api.stream(POST, origin & "/1000/ok", body = body)
    doAssert (r.httpVersion, now r.readChunk()) == ("HTTP/3", "ok")
    now r.close()
  when isSync:
    var chunks = 8
    let r = api.post(origin & "/300/ok", body = BodyProducer(proc(): string =
      if chunks == 0: return ""
      dec chunks
      pause(100)
      "chunk"))
    doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
  else:
    doAssert seen("joined") == connections, "one silent stream cost the connection"
  now api.close()
  echo "a server that did nothing was given up"

proc testDeadConnection() =
  ## A connection on which not even an acknowledgement came before `timeouts.read` gets no
  ## more requests.
  var pid = 0
  for line in lines(getEnv("NAVI_H3_HANDLES_LOG")):
    if line.startsWith("pid "): pid = parseInt(line[4 .. ^1])
  let api = client(read = 400)
  api.served("/0/ok")
  let connections = seen("joined")
  doAssert kill(Pid(pid), SIGSTOP) == 0
  var timedOut = false
  try: discard now api.get(origin & "/silent")
  except naviresp.TimeoutError: timedOut = true
  finally: discard kill(Pid(pid), SIGCONT)
  doAssert timedOut
  pause(100)
  api.served("/0/ok")
  doAssert seen("joined") == connections + 1, "the dead connection was used again"
  now api.close()
  # The origin takes the time it was stopped for a slow network, and lingers accordingly.
  doAssert waitUntil(seen("left") == seen("joined"), 20_000), "a connection stays"
  echo "a dead connection was replaced"

proc testNotProcessed() =
  ## What the server promises not to have processed is sent again whatever the method, on
  ## TCP, but never if the caller forbids that or a producer has been asked.
  for path in ["/0/reject", "/0/drop"]:
    let sent = seen("tcp POST " & path)
    let api = client()
    let r = now api.post(twoWay & path, body = "x")
    doAssert (r.httpVersion, r.body) == ("HTTP/1.1", "tcp"), r.httpVersion
    let s = now api.stream(POST, twoWay & path, body = "x")
    doAssert (s.httpVersion, now s.readChunk()) == ("HTTP/1.1", "tcp"), s.httpVersion
    now s.close()
    doAssert seen("tcp POST " & path) == sent + 2
    template mustRaise(what: string, body: untyped) =
      var why = "it succeeded"
      try: body
      except UnprocessedError: why = ""
      except CatchableError as e: why = $e.name & ": " & e.msg
      doAssert why == "", what & " " & path & ": " & why
    mustRaise("a producer"):
      discard now api.stream(POST, twoWay & path.replace("0", "50"), body = endless())
    api.config.retry.noReplay = true
    mustRaise("noReplay, POST"): discard now api.post(twoWay & path, body = "x")
    mustRaise("noReplay, GET"): discard now api.get(twoWay & path)
    mustRaise("noReplay, stream()"): discard now api.stream(POST, twoWay & path, body = "x")
    doAssert seen("tcp POST " & path) == sent + 2
    now api.close()
  let api = client()
  try:
    discard now api.post(twoWay & "/0/belie", body = "x")
    doAssert false, "it succeeded"
  except QuicSubmittedError: discard
  doAssert seen("tcp POST /0/belie") == 0
  now api.close()
  echo "a request that was not processed was sent again"

let all = commandLineParams()
template run(name: untyped) =
  if all.len == 0 or astToStr(name) in all: name()

run testDropped
run testDroppedLate
run testTrippedToken
run testUploadGivenUp
run testIdleEnd
run testReadTimeout
run testDeadConnection
run testNotProcessed
when not isSync:
  run testCloseClient
  run testBystanders
  run testDyingConnection
  run testGoaway
  run testBothDue
  run testStuckSink
echo "NAVI HTTP/3 HANDLES OK"
