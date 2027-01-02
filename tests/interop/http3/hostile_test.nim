## What an h3 server can do to a client at the wrong moment, or over and over. Built and
## run by hostile.sh with -d:useSync, -d:useAsync or -d:useChronos, against
## hostile_origin.py on NAVI_H3_HANDLES_PORT. `--list` prints the names of the tests, any
## of which may be given as arguments.
include ./clients
from navi/core/headers as naviheaders import nil
when defined(useChronos):
  from navi/backend/quic_chronos import openConnChronos, QuicConnChronos
  from std/posix as unix import getsockopt, shutdown, SHUT_RD, SO_TYPE, SocketHandle,
    SockLen, SOL_SOCKET
when isSync:
  import std/tables
  from std/posix import exitnow, fork, waitpid, SIGKILL, WNOHANG
  from navi/backend/quic {.all.} import openWsH3, wsClose, wsRecv, wsSend, WsH3Pump,
    h3ConnectTo, initH3Dial, navi_h3_close, navi_h3_flush, navi_h3_service, navi_h3_submit,
    navi_h3_upload_open, navi_h3_upload_finish, navi_h3_upload_pending

{.compile: "endless_recv.c".}
var flood {.importc: "navi_flood", nodecl.}: cint
{.emit: "/*VARSECTION*/ extern int navi_flood;".}

{.compile: "failed_submit.c".}
{.passL: "-ldl".}
var failingSubmits {.importc: "navi_failing_submits", nodecl.}: cint
{.emit: "/*VARSECTION*/ extern int navi_failing_submits;".}
var failingWrites {.importc: "navi_failing_writes", nodecl.}: cint
var writesAfterwards {.importc: "navi_writes_afterwards", nodecl.}: cint
{.emit: "/*VARSECTION*/ extern int navi_failing_writes, navi_writes_afterwards;".}

let relayed = port + 2         # hostile_origin.py's relay, which loses what /hole wants lost
let lossy = port + 3           # and the one that loses every eighth datagram
let unwilling = port + 4       # sends a GOAWAY after each handshake
let stingy = port + 6          # allows five requests, and ends none that is given up
let careless = port + 7        # allows any number, and ends none that is given up either
let slow = port + 5            # a relay that lets about 1 MB a second through
let hasty = port + 8           # drops a connection that was idle for a second
let mute = port + 9            # says nothing after the handshake
let silent = port + 10         # and this not even that
let full = port + 11           # allows no request
let headless = port + 12       # ends its control stream with the byte that says what it is
let vague = port + 13          # has two streams that get no further than half their type

proc logged(start: string): int =
  for line in lines(getEnv("NAVI_H3_HANDLES_LOG")):
    if line.startsWith(start): inc result

template comesTrue(api: Navi, cond: untyped): bool =
  ## Whether `cond` becomes true, with the connection of `api` in use: nothing else moves
  ## that of the sync client.
  waitUntil(block:
    when isSync: api.served("/ok")
    cond, 20_000)

type Body = enum bBuffered, bProduced, bUpload

const chunk = 50_000

proc producer(chunks: int): BodyProducer =
  var left = chunks
  result = proc(): string =
    if left == 0: return ""
    dec left
    repeat('b', chunk)

proc send(api: Navi, path: string, body: Body, chunks: int): (int, string) =
  case body
  of bBuffered:
    let r = now api.post(origin & path, body = repeat('b', chunks * chunk))
    result = (r.status, r.body)
  of bProduced:
    let r = now api.post(origin & path, body = producer(chunks))
    result = (r.status, r.body)
  of bUpload:
    let s = now api.stream(POST, origin & path, body = producer(chunks))
    result[0] = s.status
    while true:
      let part = now s.readChunk()
      if part.len == 0: break
      result[1].add part
    now s.close()

proc testEarlyAnswer() =
  ## The answer comes before the body is out. The caller gets it, and the server a reset:
  ## never the end of a request that is not all there, nor a byte that was not in it, though
  ## the memory of the body is given back and filled with another client's secrets.
  for (via, rounds) in [(port, 1), (lossy, 3)]:
    let api = client(via = via)
    let other = client()
    api.config.throwHttpErrors = false
    api.served("/ok")
    other.served("/ok")
    for round in 1 .. rounds:
      for path in ["/early/200", "/early/413", "/stop", "/cut"]:
        if path == "/cut" and via == lossy: continue   # what is lost of the answer then is
        for body in Body:
          let what = path & " " & $body & " via " & $via
          let (resets, done) = (seen("reset " & path), logged("complete " & path))
          let (status, text) = api.send(path, body, 100)
          doAssert (status, text) == ((if path == "/early/413": 413 else: 200), "ok"), what
          for _ in 1 .. 3:
            discard now other.post(origin & "/ok", body = repeat("SECRET", 20_000))
          if not (isSync and body == bUpload):     # (which has a connection of its own)
            doAssert api.comesTrue(seen("reset " & path) == resets + 1), what & ": no reset"
          doAssert logged("complete " & path) == done, what & ": taken for a whole request"
          doAssert seen("foreign " & path) == 0, what & ": somebody else's bytes"
    api.served("/ok")
    now api.close()
    now other.close()
  echo "an early answer cost nobody a byte"

proc testLostTail() =
  ## The request is out in full when the answer comes, but its body is lost on the way. It
  ## is sent again when the caller has long had the answer, from memory that is still there.
  let other = client()
  for body in [bBuffered, bProduced]:
    for trailers in [initHeaders(), initHeaders({"x-sum": "1"})]:
      # A connection that has been through this sends less at once, maybe not all of it.
      let api = client(via = relayed)
      api.served("/ok")
      let done = seen("complete /hole 9000")
      let sent = repeat('b', 9000)
      var asked = 0
      let r =
        if body == bBuffered:
          now api.request(POST, origin & "/hole", body = sent, trailers = trailers)
        else:
          now api.request(POST, origin & "/hole", trailers = trailers,
                       body = BodyProducer(proc(): string =
            inc asked
            if asked <= 3: sent[0 ..< 3000] else: ""))
      doAssert (r.status, r.body) == (200, "ok")
      doAssert seen("complete /hole 9000") == done, "nothing was lost"
      for _ in 1 .. 3: discard now other.post(origin & "/ok", body = repeat("SECRET", 1500))
      pause(300)
      doAssert api.comesTrue(seen("complete /hole 9000") == done + 1),
        $body & ": the rest never came"
      now api.close()
  doAssert seen("foreign /hole") == 0, "somebody else's bytes"
  doAssert seen("reset /hole") == 0
  now other.close()
  echo "a lost body was sent again after the answer"

proc testHoard() =
  ## A server that does not acknowledge a reset keeps the body in our memory. That is
  ## bounded: the connection gets no new request once it is too much.
  let api = client(via = relayed)
  api.served("/ok")
  for (size, more) in [(1, 0), (70, 1)]:
    let connections = seen("joined")
    let r = now api.post(origin & "/hole", body = repeat('b', size * 1024 * 1024))
    doAssert (r.status, r.body) == (200, "ok")
    api.served("/ok")
    doAssert seen("joined") == connections + more, $size & " MiB"
  now api.close()
  echo "a client did not hoard what nobody acknowledged"

proc testBusyProducer() =
  ## A producer is asked for the body in the middle of a packet. Whatever it does with the
  ## client then must wait for the end of that, or go elsewhere.
  let api = client()
  api.served("/ok")
  when isSync:
    var asked = 0
    let r = api.post(origin & "/ok", body = BodyProducer(proc(): string =
      inc asked
      api.served("/ok")
      if asked < 3: "bbb" else: ""))
    doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
    doAssert seen("complete /ok 6") == 1
    api.served("/ok")
    asked = 0
    var why = ""
    try:
      discard api.post(origin & "/never", body = BodyProducer(proc(): string =
        inc asked
        api.close()
        "bbb"))
    except ClientClosedError: why = "closed"
    doAssert why == "closed" and asked == 1, why & " " & $asked
    # The answer to what it asks may be that h3 is elsewhere. The connection that is in use
    # then ends after the request, not in the middle of it.
    for (path, then) in [("/moved/" & $hasty, $hasty), ("/clear", "tcp")]:
      let api = client()
      proc where(): string = api.get(twoWay & "/where").body
      doAssert where() == $port
      asked = 0
      let r = api.post(twoWay & "/ok", body = BodyProducer(proc(): string =
        inc asked
        if asked == 1: discard api.get(twoWay & path)
        if asked < 3: "bbb" else: ""))
      doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok"), path
      doAssert waitUntil(seen("left") == seen("joined")), path & ": the old one was left open"
      doAssert where() == then, path
      api.close()
  else:
    var inner: seq[Future[Response]]
    var asked = 0
    let body: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
      inc asked
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}: inner.add api.get(origin & "/ok")
      if asked < 3: "bbb" else: ""
    let r = now api.post(origin & "/ok", body = body)
    doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
    doAssert seen("complete /ok 6") == 1
    for f in inner: doAssert failure(f) == nil and f.read.httpVersion == "HTTP/3"
    let connections = seen("joined")
    for body in [bProduced, bUpload]:
      let token = newCancelToken()
      asked = 0
      let given = BodyProducer(proc(): string =
        inc asked
        if asked == 2: token.cancel()
        "bbb")
      if body == bProduced:
        failure(api.post(origin & "/never", body = given, cancel = token)).must(
          RequestCancelledError, "request()")
      else:
        failure(api.stream(POST, origin & "/never", body = given, cancel = token)).must(
          RequestCancelledError, "stream()")
      doAssert asked == 2, $asked
      doAssert waitUntil(seen("reset /never") == seen("open /never")), $body & ": no reset"
      doAssert logged("complete /never") == 0
      pause(100)
    api.served("/ok")
    doAssert seen("joined") == connections, "the connection was lost"
  now api.close()
  echo "a producer that used its own client did no harm"

type Failing = enum
  fOwn = "IOError: the producer broke"
  fQuic = "QuicError: the producer broke"
  fLate = "TimeoutError: "

proc failing(how: Failing): BodyProducer =
  ## Gives one part of a body and then fails, with `fLate` by nothing but its silence.
  var asked = 0
  result = proc(): string {.closure, raises: [CatchableError].} =
    inc asked
    if asked == 1: return "bbb"
    case how
    of fOwn: raise newException(IOError, "the producer broke")
    of fQuic: raise newException(QuicError, "the producer broke")
    of fLate: os.sleep(400)

proc testProducerFails() =
  ## The end of a body whose producer gives up is a reset, and the caller hears why at
  ## once, though the server says nothing.
  let api = client()
  for url in [origin, twoWay]:    # an endpoint that has answered is not blamed for `fLate`
    doAssert (now api.get(url & "/ok")).httpVersion == "HTTP/3"
  let connections = seen("joined")
  for how in Failing:
    let (opened, resets) = (logged("open /never"), seen("reset /never"))
    api.config.timeouts.attempt = if how == fLate: 300 else: 0
    var why = ""
    let ms = timed:
      try: discard now api.post(twoWay & "/never", body = failing(how))
      except CatchableError as e: why = $e.name & ": " & e.msg
    doAssert why.startsWith($how), $how & ": " & why
    doAssert ms < 1000, $ms
    pause(100)
    doAssert waitUntil(seen("reset /never") - resets == logged("open /never") - opened)
    doAssert logged("complete /never") == 0, $how & ": taken for a whole request"
    doAssert logged("tcp POST /never") == 0, $how & ": sent again without its body"
  api.config.timeouts.attempt = 0
  api.config.timeouts.total = 300
  for lateTrailers in [false, true]:
    var left = 2
    let parts: BodyProducer = proc(): string =
      dec left
      if left > 0: return "bbb"
      if not lateTrailers: os.sleep(400)
    let trailers: TrailerProducer = proc(): naviheaders.Headers =
      if lateTrailers: os.sleep(400)
    var why = ""
    try: discard now api.stream(POST, origin & "/never", body = parts, trailersAtEnd = trailers)
    except naviresp.TimeoutError: why = "timed out"
    doAssert why == "timed out", "lateTrailers=" & $lateTrailers
    pause(100)
    doAssert logged("complete /never") == 0, "ended late, but taken for a whole request"
  api.config.timeouts.total = 0
  let r = now api.get(twoWay & "/ok")
  doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
  when not isSync: doAssert seen("joined") == connections, "the connection was lost"
  now api.close()
  echo "a producer that failed ended its request"

proc testFlood() =
  ## More datagrams than one can read keep no request from its limits, nor from its answer.
  for (total, read) in [(500, 0), (0, 500)]:
    let api = client()
    api.served("/ok")                              # the handshake is not what is timed
    (api.config.timeouts.total, api.config.timeouts.read) = (total, read)
    flood = 1
    var why = ""
    let ms = timed:
      try: discard now api.get(origin & "/never")
      except naviresp.TimeoutError: why = "timed out"
    doAssert why == "timed out" and ms in 490 .. 1500, why & " after " & $ms & " ms"
    api.config.timeouts = default(typeof(api.config.timeouts))    # it may take its time
    api.served("/ok")
    let s = now api.stream(POST, origin & "/ok", body = producer(3))
    doAssert (now s.readChunk()) == "ok"
    now s.close()
    now api.close()
    flood = 0
  echo "a flood of datagrams outran nothing"

proc testInterim() =
  ## Nothing of an interim response gets into the final one, however many there are.
  let api = client()
  for path in ["/hints/1", "/hints/2000"]:
    let r = now api.get(origin & path)
    doAssert (r.status, r.body) == (200, "ok")
    doAssert "x-early" notin r.headers and "set-cookie" notin r.headers, $r.headers
    doAssert api.jar.len == 0, "a cookie of an interim response was kept"
    let s = now api.stream.get(origin & path)
    doAssert s.status == 200 and "x-early" notin s.headers
    now s.close()
  now api.close()
  echo "interim responses left no trace"

proc testFatFields() =
  ## A header section is bounded, as on http/1.1 and h2, whichever it is.
  let api = client()
  api.served("/ok")
  let connections = seen("joined")
  for where in ["head", "interim", "tail"]:
    for streamed in [false, true]:
      var why = ""
      try:
        if streamed:
          let s = now api.stream.get(origin & "/fat/" & where)
          while (now s.readChunk()).len > 0: discard
        else: discard now api.get(origin & "/fat/" & where)
      except naviresp.HeaderTooLargeError: why = "too large"
      doAssert why == "too large", where & " streamed=" & $streamed
  # Just over the limit, so that the section is complete when it is looked at: what there
  # is of it must not pass for all of it, though nobody reads the body.
  for count in [126, 127, 128, 130]:
    for round in 1 .. 3:
      var got = -1
      try:
        let s = now api.stream.get(origin & "/fields/" & $count)
        got = 0
        for name, _ in s.headers:
          if name.startsWith("x-"): inc got
        now s.close()
      except naviresp.HeaderTooLargeError: discard
      doAssert got == (if count == 126: 126 else: -1), $got & " of " & $count & " fields"
  api.served("/ok")
  when not isSync: doAssert seen("joined") == connections, "the connection was lost"
  now api.close()
  echo "a header section without end was refused"

proc testCappedDrip() =
  ## `maxResponseBytes` ends a response that never does.
  let api = client(read = 1000)
  api.config.maxResponseBytes = 5000
  api.served("/ok")
  let gone = seen("gone /drip")
  var why = ""
  let ms = timed:
    try: discard now api.get(origin & "/drip")
    except naviresp.ResponseTooLargeError: why = "too large"
  doAssert why == "too large" and ms < 1000, why & " after " & $ms & " ms"
  doAssert waitUntil(seen("gone /drip") == gone + 1), "the server was not told"
  now api.close()
  echo "a response was cut off at maxResponseBytes"

proc testPassedBodies() =
  ## Nobody gets the body of a redirect that is followed, a challenge that is answered or a
  ## status that is retried. One that does not end holds nothing, and costs the server a
  ## reset, not the connection. One that ends soon does not even cost that.
  for how in ["hang", "later"]:
    for status in [302, 401, 503]:
      let path = "/" & how & "/" & $status
      let api = client()
      api.config.throwHttpErrors = false
      api.config.auth = digestAuth("u", "p")
      api.config.retry.limit = 1
      api.config.retry.maxDelay = 1
      api.config.timeouts.total = 8_000
      api.served("/ok")
      let joined = logged("joined")
      let r = now api.get(origin & path)
      doAssert (r.status, r.body) == (200, "ok"), path
      api.served("/ok")
      if how == "hang": doAssert api.comesTrue(logged("gone " & path) == 1), path
      doAssert logged("joined") == joined, path & ": another connection"
      doAssert logged("gone /later") == 0
      now api.close()
  # Nor does it matter what becomes of the request.
  let api = client()
  api.config.timeouts.total = 8_000
  var pulls = 0
  let r = now api.post(origin & "/hang/303", body = BodyProducer(proc(): string =
    inc pulls
    repeat('b', chunk)))
  doAssert (r.status, r.body) == (200, "ok") and pulls > 0
  now api.close()
  echo "nobody waits for a body that nobody gets"

proc testCapChanges() =
  ## `maxResponseBytes` is that of the request, not the one its connection was opened with.
  let api = client(total = 3000)
  proc outcome(path: string): string =
    try:
      let r = now api.get(origin & path)
      doAssert r.httpVersion == "HTTP/3"
      result = $r.body.len
    except naviresp.ResponseTooLargeError: result = "too large"
    except CatchableError as e: result = e.msg
  doAssert outcome("/give/20000") == "20000"
  api.config.maxResponseBytes = 5000
  doAssert outcome("/drip") == "too large", outcome("/drip")
  doAssert outcome("/give/5000") == "5000"
  api.config.maxResponseBytes = 0
  doAssert outcome("/give/20000") == "20000"
  when not isSync: doAssert seen("joined") == 1    # (it closes one after an error)
  now api.close()
  echo "a changed maxResponseBytes applied at once"

proc testRefusedBody() =
  ## A producer keeps nothing alive once the server has refused the rest of the body.
  proc mustTimeOut(what: string, open: proc(api: Navi)) =
    let api = client(read = 500)
    var why = "it succeeded"
    let ms = timed:
      try: open(api)
      except CatchableError as e: why = e.msg
    doAssert "read timed out" in why and ms < 1500, what & ": " & why & " after " & $ms & " ms"
    now api.close()
  var asked = 0
  let slow: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
    inc asked
    os.sleep(60)
    "b"
  mustTimeOut("request()", proc(api: Navi) = discard now api.post(origin & "/refuse", body = slow))
  doAssert asked < 12, "asked " & $asked & " times"
  mustTimeOut("stream()", proc(api: Navi) =
    discard now api.stream(POST, origin & "/refuse", body = slow))
  when not isSync:
    let never = newFuture[string]("never")
    var pulls = 0
    let stuck: AsyncBodyProducer = proc(): Future[string] =
      inc pulls
      if pulls > 1: return never
      result = newFuture[string]("first")
      result.complete("b")
    mustTimeOut("a producer that waits", proc(api: Navi) =
      discard now api.stream(POST, origin & "/refuse", body = stuck))
  when isSync:                 # nor does it hold up a request that goes out after it
    let tls = client().config.tls
    let c = h3ConnectTo("localhost", initH3Dial(@[], 0, 0, tls), port, "localhost", "", tls)
    let upload = navi_h3_upload_open(c, "POST", "/refuse", nil)
    doAssert upload >= 0 and navi_h3_flush(c) == 0
    doAssert waitUntil(navi_h3_service(c) == 0 and
                       navi_h3_upload_pending(c, upload) == -1), "it was not refused"
    for _ in 1 .. 10:          # (a packet of QUIC's own would hide it: let those go first)
      doAssert navi_h3_flush(c) == 0
      pause(20)
      doAssert navi_h3_service(c) == 0
    doAssert navi_h3_flush(c) == 0
    doAssert navi_h3_upload_finish(c, upload, "") == 0
    let before = seen("open /ok")
    doAssert navi_h3_submit(c, "GET", "/ok", nil, nil, 0, nil, nil, "", 1, 0, 0) >= 0
    doAssert navi_h3_flush(c) == 0
    doAssert waitUntil(seen("open /ok") == before + 1), "the next request did not go out"
    navi_h3_close(c)
  echo "a refused body kept no request alive"

template error(body: untyped): string =
  ## The name of the exception that `body` raises, and its message.
  block:
    var raised = "nothing"
    try: body
    except CatchableError as e: raised = $e.name & ": " & e.msg
    raised

proc testMalformed() =
  ## A response that is none is an `IOError` of its request alone, as over h2, and no part
  ## of it is dropped behind the caller's back (#651, #653).
  let api = client()
  api.served("/ok")
  for how in ["nul", "crlf", "name", "unnamed", "upper", "hop", "lengths", "long", "status",
              "tail", "pseudo", "empty"]:
    let path = "/bad/" & how
    when not isSync:
      let tardy = seen("open /tardy")
      let other = api.post(origin & "/tardy", body = "b")
      doAssert waitUntil(seen("open /tardy") == tardy + 1)
    let why = error: discard now api.get(origin & path)
    let wanted = if how == "long": "IOError: navi: response body length"
                 else: "IOError: navi: malformed http/3 response"
    doAssert why.startsWith(wanted), path & ": " & why
    let streamed = error:
      let s = now api.stream.get(origin & path)
      while (now s.readChunk()).len > 0: discard
    doAssert streamed.startsWith(wanted), "stream(), " & path & ": " & streamed
    when not isSync:
      doAssert (now other).body == "ok", path & " took another request with it"
      doAssert seen("joined") == 1
  var why = error: discard now api.get(origin & "/bad/open")    # it has not ended
  doAssert why.startsWith("IOError: navi: malformed"), why
  doAssert waitUntil(seen("gone /bad/open") == 1), "the server was not told"
  for how in ["here", "later"]:      # nor is there any difference for those after it
    why = error: discard now api.get(origin & "/spoil/" & how)
    doAssert why.startsWith("IOError: navi: malformed"), how & ": " & why
    why = error: discard now api.get(origin & "/bad/nul")
    doAssert why.startsWith("IOError: navi: malformed"), "after " & how & ": " & why
    why = error: discard now api.get(origin & "/field/70000")
    doAssert why.startsWith("HeaderTooLargeError"), "after " & how & ": " & why
  when not isSync: doAssert seen("joined") == 1
  let odd = now api.get(origin & "/odd")
  doAssert odd.headers.getAll("x-a") == @["1", " 2\t", "\x01", "4 "], $odd.headers
  doAssert odd.headers["x(a)"] == "3"
  doAssert odd.trailers.getAll("x-t") == @["5 ", "6", "7 "], $odd.trailers
  now api.close()
  echo "a malformed response was an error of its own"

proc testLargeField() =
  ## A single field that nghttp3 has no room for ends its stream, and leaves the decoder
  ## that all streams share as it was (#657).
  let api = client()
  api.served("/ok")
  doAssert (now api.get(origin & "/field/65000")).headers["x-a"].len == 65000
  api.served("/name/256")
  let named = error: discard now api.get(origin & "/name/257")
  doAssert named.startsWith("HeaderTooLargeError") and "256 bytes" in named, named
  for streamed in [false, true]:
    when not isSync:
      let tardy = seen("open /tardy")
      let other = api.post(origin & "/tardy", body = "b")
      doAssert waitUntil(seen("open /tardy") == tardy + 1)
    let why = error:
      if streamed: discard now api.stream.get(origin & "/field/70000")
      else: discard now api.get(origin & "/field/70000")
    doAssert why.startsWith("HeaderTooLargeError"), why
    when not isSync:
      doAssert (now other).body == "ok", "it took another request with it"
      doAssert seen("joined") == 1
    api.served("/ok")
  # What came before it counts, even in the same packet.
  let s = now api.stream.get(origin & "/tail/70000")
  doAssert s.status == 200
  doAssert (now s.readChunk()) == "ok"
  let late = error: discard now s.readChunk()
  doAssert late.startsWith("HeaderTooLargeError"), late
  api.served("/ok")
  when not isSync: doAssert seen("joined") == 1
  now api.close()
  when not isSync:             # nor does one for a request that was given up
    let other = client(via = careless)
    other.served("/ok")
    let connections = seen("joined")
    let token = newCancelToken()
    let request = other.get(origin & "/late/70000", cancel = token)
    doAssert waitUntil(seen("open /late/70000") == 1)
    token.cancel()
    doAssert request.failure of RequestCancelledError
    let drip = now other.stream.get(origin & "/drip")
    doAssert waitUntil(seen("sent /late/70000") == 1)
    for _ in 1 .. 20: doAssert (now drip.readChunk()).len > 0
    now drip.close()
    other.served("/ok")
    doAssert seen("joined") == connections
    now other.close()
  echo "a field that was too large was an error of its own"

proc testCriticalStreams() =
  ## The server may no more reset its control stream or a QPACK stream than end it, and is
  ## told so (#654).
  for which in ["control", "encoder", "decoder"]:
    let api = client(read = 5000)      # there is no answer
    api.served("/ok")
    let told = seen("told 104")
    let why = error: discard now api.post(origin & "/unset/" & which, body = "b")
    doAssert why.startsWith("KeepAliveRaceError"), which & ": " & why
    doAssert waitUntil(seen("told 104") == told + 1), which & ": not told"
    now api.close()
  # Any other may, even within its type (RFC 9114 6.2).
  let api = client(read = 5000, via = vague)
  for how in ["end", "reset"]: api.served("/stub/" & how)
  when not isSync: doAssert seen("joined") == 4
  now api.close()
  echo "a stream that must not end was not reset without a word"

proc testErrors() =
  ## What ends a request over h3 raises what it does over h1 and h2 (#652), and what ended
  ## a `stream()` is what every later read of it raises (#655, #656).
  doAssert QuicError is IOError
  for path in ["/die", "/unset/encoder"]:
    for streamed in [false, true]:
      let api = client(http = {H3}, read = 5000)
      let why = error:
        if streamed: discard now api.stream(POST, origin & path, body = "b")
        else: discard now api.post(origin & path, body = "b")
      doAssert why.startsWith("KeepAliveRaceError: "), path & ", " & $streamed & ": " & why
      now api.close()
  let api = client(http = {H3})
  for how in ["die", "reset"]:
    let why = error: discard now api.get(origin & "/torn/" & how)
    doAssert why.startsWith("IOError: "), how & ": " & why
    for uploading in [false, true]:
      let s = if uploading: now api.stream(POST, origin & "/torn/" & how, body = "b")
              else: now api.stream.get(origin & "/torn/" & how)
      doAssert (now s.readChunk()) == "part"
      var first, inside: string
      try: discard now s.readChunk()
      except CatchableError as e:
        first = $e.name & ": " & e.msg
        inside = error: discard now s.readChunk()
      doAssert first.startsWith("IOError: ") and "drained" notin first, how & ": " & first
      let later = error: discard now s.readChunk()
      doAssert inside.split('\n')[0] == first.split('\n')[0], first & " / " & inside
      doAssert later.split('\n')[0] == first.split('\n')[0], first & " / " & later
      now s.close()
  for (path, wanted) in [("/die", "KeepAliveRaceError: "), ("/reset/102", "QuicSubmittedError: "),
                         ("/reset/10b", "UnprocessedError: "), ("/bad", "IOError: ")]:
    let why = error: discard now api.websocket("wss" & origin[5 .. ^1] & path)
    doAssert why.startsWith(wanted), "WebSocket, " & path & ": " & why
  when not isSync:             # the body and its end are read at once
    api.config.maxResponseBytes = 3
    let answer = api.get(origin & "/glut")
    doAssert waitUntil(seen("open /glut") == 1)
    os.sleep(500)
    let why = error: discard now answer
    doAssert why.startsWith("ResponseTooLargeError: "), why
  now api.close()
  echo "errors were the documented ones"

proc testKeyedPost() =
  ## A POST whose connection ends without an answer goes out again if it has an
  ## `Idempotency-Key`, and only then (#658).
  let keyed = initHeaders({"Idempotency-Key": "1"})
  for streamed in [false, true]:
    proc ask(api: Navi, headers = initHeaders()): string =
      let e = error:
        if streamed:
          let s = now api.stream(POST, twoWay & "/die", headers = headers, body = "b")
          result = s.httpVersion
          now s.close()
        else:
          result = (now api.post(twoWay & "/die", headers = headers, body = "b")).httpVersion
      if e != "nothing": result = e.split(':')[0]
    for used in [false, true]:
      let api = client()
      template answered() =
        if used: doAssert (now api.get(twoWay & "/ok")).httpVersion == "HTTP/3"
      answered()
      let sent = seen("tcp POST /die")
      doAssert api.ask() == "KeepAliveRaceError"
      doAssert seen("tcp POST /die") == sent
      now api.close()
      let other = client()
      if used: doAssert (now other.get(twoWay & "/ok")).httpVersion == "HTTP/3"
      doAssert other.ask(keyed) == "HTTP/1.1"
      doAssert seen("tcp POST /die") == sent + 1
      now other.close()
      let once = client()
      once.config.retry.noReplay = true
      doAssert once.ask(keyed) == "KeepAliveRaceError"
      now once.close()
  echo "a POST with a key was sent again"

proc testBegun() =
  ## A GET is not sent again, over h2 or h1, once its response has begun.
  let api = client()
  template sentOnce(path: string, call: untyped) =
    var failure: ref CatchableError
    try: discard call
    except CatchableError as e: failure = e
    doAssert failure of IOError, path
    doAssert not (failure of QuicError), path & ": " & $failure.name & ": " & failure.msg
    doAssert waitUntil(seen("open " & path) == 1), path
    doAssert logged("tcp") == 0, path
  for what in ["interim", "head"]:
    sentOnce("/begun/" & what & "?1", now api.get(twoWay & "/begun/" & what & "?1"))
  sentOnce("/begun/interim?2", now api.stream.get(twoWay & "/begun/interim?2"))
  now api.close()
  echo "a response that had begun was not asked for twice"

proc testStuck() =
  ## A server that acknowledges everything but answers nothing: an attempt that times out
  ## takes no later request with it.
  let api = client()
  api.served("/ok")
  let before = logged("joined")
  api.config.timeouts.attempt = 500
  var error = ""
  try: discard now api.get(origin & "/refuse")
  except CatchableError as e: error = $e.name
  doAssert error == "TimeoutError", error
  api.config.timeouts.attempt = 0
  api.served("/ok")
  doAssert logged("joined") == before + 1
  now api.close()
  echo "an attempt that timed out left the connection to nobody else"

proc testNoContent() =
  ## Content where a response can have none: the caller gets an error, never the content,
  ## and that is the end of the stream only.
  let api = client()
  api.config.throwHttpErrors = false
  for (verb, path) in [(GET, "/early/204"), (GET, "/early/304"), (HEAD, "/early/200")]:
    for streamed in [false, true]:
      var failed = false
      try:
        if streamed:
          let s = now api.stream(verb, origin & path)
          doAssert (now s.readChunk()) == "", path
        else: discard now api.request(verb, origin & path)
      except CatchableError: failed = true
      doAssert failed, path & ", streamed: " & $streamed
      api.served("/ok")
  when not isSync: doAssert seen("joined") == 1
  now api.close()
  echo "content where there can be none was refused"

proc testUnwilling() =
  ## A server that sends a GOAWAY after every handshake costs one connection for all who
  ## wait for it, not one for each. The connection is closed once nobody can use it, and
  ## the endpoint left alone for a while.
  let api = client(via = unwilling)
  privateAccess(typeof(api[]))
  proc overTcp(): string =
    let r = now api.post(twoWay & "/x", body = "b")
    r.httpVersion & " " & r.body
  when isSync: doAssert overTcp() == "HTTP/1.1 tcp"
  else:
    var all: seq[Future[Response]]
    for i in 1 .. 30: all.add api.post(twoWay & "/x", body = "b")
    for fut in all:
      doAssert waitUntil(fut.finished)
      let r = now fut
      doAssert (r.httpVersion, r.body) == ("HTTP/1.1", "tcp")
    doAssert seen("joined") <= 2, $seen("joined") & " connections"
  for _ in 1 .. 3:
    let joined = seen("joined")
    doAssert overTcp() == "HTTP/1.1 tcp"        # finds that the last one is of no use
    doAssert waitUntil(seen("left") == joined), "a useless connection stays"
    doAssert seen("joined") == joined, "asked again"
    for offer in ["clear", "h3=\":" & $unwilling & "\""]:
      api.altSvc.record("https", "localhost", port + 1, offer)
    doAssert overTcp() == "HTTP/1.1 tcp"
    doAssert waitUntil(seen("joined") > joined)
  now api.close()
  doAssert waitUntil(seen("left") == seen("joined"))
  echo "an unwilling server was left alone"

proc testUsedUp() =
  ## A connection on which the server allows no more requests, and has none to answer, is
  ## replaced. It would be of no use for as long as it lives.
  when not isSync:                              # which closes it after a timeout anyway
    let api = client(via = stingy)
    for connection in 1 .. 3:
      api.config.timeouts.total = 0
      api.served("/ok")
      doAssert seen("joined") == connection
      for path in ["/never", "/never", "/ok", "/never"]:     # (after three h3 is left alone)
        api.config.timeouts.total = if path == "/ok": 0 else: 100
        var why = ""
        try: discard now api.get(origin & path)
        except naviresp.TimeoutError: why = "timeout"
        doAssert why == (if path == "/ok": "" else: "timeout")
    # Also while something else goes on there, which is left to finish.
    api.config.timeouts.total = 0
    let s = now api.stream.get(origin & "/drip")
    for _ in 1 .. 4:
      let token = newCancelToken()
      let request = api.request(GET, origin & "/never", cancel = token)
      pause(20)
      token.cancel()
      doAssert request.failure of RequestCancelledError
    pause(1100)
    let connections = seen("joined")
    api.served("/ok")
    doAssert seen("joined") == connections + 1
    doAssert (now s.readChunk()).len > 0
    now s.close()
    now api.close()
  echo "a used up connection was replaced"

proc testAbandoned() =
  ## What the server does not end stays in our memory. That is bounded for requests without
  ## a body too, here by their headers.
  when not isSync:                              # which closes the connection
    let api = client(via = careless)
    let headers = initHeaders({"x-pad": repeat('p', 60_000)})
    let before = seen("open /never")
    for round in 1 .. 24:
      if round == 20: doAssert seen("joined") == 1
      var requests: seq[Future[Response]]
      let token = newCancelToken()
      for _ in 1 .. 50:
        requests.add api.request(GET, origin & "/never", headers = headers, cancel = token)
      # aioquic itself ends those that it had not read to the end.
      doAssert waitUntil(seen("open /never") == before + round * requests.len)
      token.cancel()
      for request in requests: doAssert request.failure of RequestCancelledError
      api.served("/ok")
    doAssert seen("joined") == 2, $seen("joined")
    now api.close()
  echo "abandoned requests did not pile up"

proc testSlowUpload() =
  ## A body that the network takes slowly outlives `timeouts.read`: each acknowledgement
  ## is progress, also when nothing else is left to do but to wait for them.
  let api = client(read = 700, via = slow)
  api.served("/ok")
  for body in [bBuffered, bUpload]:
    let ms = timed: doAssert api.send("/ok", body, 60) == (200, "ok")
    doAssert ms > 2100, "it took only " & $ms & " ms"
  now api.close()
  echo "a slow upload was let finish"

proc testFailedSubmits() =
  ## Requests that fail before their first byte use up nothing of what the server grants.
  let api = client()
  api.served("/ok")
  when isSync:                                  # it takes a new connection after that
    failingSubmits = 1
    api.served("/ok")
    doAssert seen("joined") == 2
  else:
    for body in Body:
      for _ in 1 .. 150:                        # the origin allows 128 at a time
        failingSubmits = 1
        var failed = false
        try: discard api.send("/ok", body, 1)
        except CatchableError: failed = true
        doAssert failed and failingSubmits == 0, $body
        api.served("/ok")                       # (else h3 would be left alone)
    doAssert seen("joined") == 1
  now api.close()
  echo "failed requests gave their streams back"

proc testFailedWrite() =
  ## When a packet cannot be finished, nothing more is written on the connection: the
  ## library may still hold a pointer to the buffer of the call that failed.
  let api = client()
  for body in Body:
    api.served("/ok")
    let connections = seen("joined")
    failingWrites = 2                            # the first has begun a packet
    var why = ""
    try: discard api.send("/ok", body, 1)
    except CatchableError as e: why = e.msg
    doAssert (if isSync: "nghttp3 writev_stream" else: "closed") in why, $body & ": " & why
    doAssert failingWrites == 0 and writesAfterwards == 0, $writesAfterwards & " writes"
    api.served("/ok")
    doAssert seen("joined") == connections + 1
  now api.close()
  echo "a failed connection was not written to"

proc testLargeAnswer() =
  ## A buffered response larger than the stream's flow-control window (8 MiB).
  let api = client(read = 3000)
  const size = 20_000_000
  let r = now api.get(origin & "/give/" & $size)
  doAssert (r.httpVersion, r.body.len) == ("HTTP/3", size)
  let s = now api.stream.get(origin & "/give/" & $size)
  var got = 0
  while true:
    let part = now s.readChunk()
    if part.len == 0: break
    if got < size div 2 and got + part.len >= size div 2: pause(1000)
    got += part.len
  doAssert got == size
  now api.close()
  echo "a large response arrived"

proc testLateError() =
  ## An error that comes together with something the caller waits for ends whatever comes
  ## next on the connection, at once, although there is no time limit.
  let api = client()
  for path in ["/short", "/fatal/body"]:
    var got, why = ""
    let ms = timed:
      try:
        let s = now api.stream.get(origin & path)
        doAssert s.status == 200
        while true:
          let part = now s.readChunk()
          if part.len == 0: break
          got.add part
      except IOError as e: why = e.msg
    doAssert why.len > 0 and ms < 1000, path & ": \"" & got & "\", \"" & why & "\" in " & $ms
    if path == "/short": doAssert "Content-Length" in why, why
    elif isSync: doAssert "nghttp3 read_stream" in why, why
  for _ in 1 .. 3:
    let r = now api.post(origin & "/fatal/answer", body = "b")
    doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
  doAssert seen("open /fatal/answer") == 3
  api.served("/ok")
  now api.close()
  # A stream that must not end is not overlooked when all of it is one byte.
  let other = client(via = headless)
  doAssert (now other.get(twoWay & "/ok")).httpVersion == "HTTP/1.1"
  now other.close()
  echo "an error was not lost behind the data it came with"

proc testIdle() =
  ## A request that follows a pause goes out on a new connection if the server must have
  ## dropped the old one by then. A POST could not be sent again.
  let api = client(via = hasty)
  for round in 1 .. 3:
    let ms = timed:
      let r = now api.post(origin & "/ok", body = "b")
      doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
    doAssert ms < 1000, $ms
    doAssert seen("joined") == round
    os.sleep(if round == 1: 1100 else: 2000)        # the event loops sleep as well
  when isSync:                 # Nor is it kept while the client is used for other origins.
    privateAccess(typeof(api[]))
    doAssert api.h3conns.len == 1
    api.altSvc.record("https", "localhost", port + 1, "clear")
    doAssert api.get(twoWay & "/").body == "tcp"
    doAssert api.h3conns.len == 0
  now api.close()
  echo "a connection that was idle for too long was not used"

when not isSync:
  proc testBlockedLoop() =
    ## What came while the event loop was blocked is taken in, but is no sign of life of a
    ## connection that the server must have dropped by now.
    let api = client(via = hasty)
    for round in 1 .. 2:
      let request = api.get(origin & "/tardy")
      doAssert waitUntil(seen("open /tardy") == round)
      os.sleep(2000)
      let r = now request
      doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
      let ms = timed:
        doAssert (now api.post(origin & "/ok", body = "b")).httpVersion == "HTTP/3"
      doAssert ms < 1000, $ms
      doAssert seen("joined") == round + 1
    now api.close()
    echo "an old datagram was no sign of life"

proc offered(api: Navi): bool =
  ## Whether the next request to `twoWay` would go over h3.
  privateAccess(typeof(api[]))
  api.altSvc.h3Endpoint("https", "localhost", port + 1).isSome

proc testUnanswered() =
  ## An endpoint that has yet to answer anything is left alone after a failure, one that
  ## has answered before after two. An answer makes up for all of them.
  proc version(api: Navi, streamed = false, path = "/ok"): string =
    try:
      if streamed:
        let s = now api.stream.get(twoWay & path)
        result = s.httpVersion
        now s.close()
      else: result = (now api.request(POST, twoWay & path, body = "b")).httpVersion
    except naviresp.TimeoutError: result = "timeout"
    except IOError: result = "lost"
  for limit in ["read", "attempt", "total"]:
    for streamed in [false, true]:
      let api = client(via = mute)
      case limit
      of "read": api.config.timeouts.read = 2000
      of "attempt": api.config.timeouts.attempt = 2000
      else: api.config.timeouts.total = 2000
      let what = limit & " streamed=" & $streamed
      doAssert api.version(streamed) == "timeout", what
      api.config.timeouts = default(typeof(api.config.timeouts))
      doAssert api.version(streamed) == "HTTP/1.1", what
      now api.close()
  block:
    let api = client()
    doAssert api.version(path = "/die") == "lost"
    doAssert api.version() == "HTTP/1.1"
    now api.close()
  block:
    let api = client()
    for _ in 1 .. 2:
      doAssert api.version() == "HTTP/3"
      doAssert api.version(path = "/die") == "lost"       # it has answered on that one
      doAssert api.version(path = "/die") == "lost"
    doAssert api.version() == "HTTP/3"
    for _ in 1 .. 3: doAssert api.version(path = "/die") == "lost"
    doAssert api.version() == "HTTP/1.1"
    now api.close()
  block:                       # each kind of request can show that the endpoint works
    let api = client()
    doAssert api.version(streamed = true) == "HTTP/3"
    doAssert api.version(path = "/die") == "lost"
    doAssert api.version() == "HTTP/3"
    now api.close()
  block:                       # and so does an answer that has only begun
    let api = client()
    doAssert api.version(path = "/fatal/body") == "lost"
    doAssert api.version() == "HTTP/3"
    now api.close()
  for streamed in [false, true]:               # it lets nobody ask anything
    let api = client(via = full)
    doAssert api.version(streamed) == "HTTP/1.1"
    doAssert not api.offered, "asked again, streamed=" & $streamed
    now api.close()
  block:                       # what counts of a second attempt is the time that it had
    let api = client(total = 1600, via = mute)
    privateAccess(typeof(api[]))
    api.altSvc.record("https", "localhost", port + 1, "clear")
    api.config.retry.limit = 1
    var why = ""
    try: discard now api.get(twoWay & "/busy")
    except naviresp.TimeoutError: why = "timeout"
    doAssert why == "timeout" and logged("tcp GET /busy") == 1
    doAssert not api.offered, "the second attempt was not counted"
    now api.close()
  when not isSync:
    # What the caller gives up says nothing, unless it took half of the time there was.
    for (total, attempt, streamed, ms, counts) in [
        (0, 0, false, 200, false), (0, 2000, true, 200, false), (0, 2000, true, 1300, true),
        (2000, 0, false, 200, false), (2000, 0, true, 200, false),
        (2000, 0, false, 1300, true), (2000, 0, true, 1300, true)]:
      let api = client(total = total)
      api.config.timeouts.attempt = attempt
      let token = newCancelToken()
      let gaveUp =
        if streamed:
          let request = api.stream(GET, twoWay & "/never", cancel = token)
          pause(ms)
          token.cancel()
          request.failure
        else:
          let request = api.request(GET, twoWay & "/never", cancel = token)
          pause(ms)
          token.cancel()
          request.failure
      doAssert gaveUp of RequestCancelledError
      doAssert api.offered == not counts, $(total, attempt, streamed, ms)
      now api.close()
    block:                     # What fails together is one failure.
      let api = client()
      doAssert api.version() == "HTTP/3"
      doAssert api.version(path = "/die") == "lost"
      let open = seen("open /never")
      var requests: seq[Future[Response]]
      for _ in 1 .. 4: requests.add api.request(POST, twoWay & "/never", body = "b")
      doAssert waitUntil(seen("open /never") == open + requests.len)
      doAssert api.version(path = "/die") == "lost"
      for request in requests: doAssert request.failure of KeepAliveRaceError
      doAssert api.version() == "HTTP/3"
      now api.close()
    for streamed in [false, true]:             # An answer that comes later ends the backoff.
      let api = client()
      proc late(api: Navi, url: string): Future[string] {.async.} =
        if streamed:
          let s = await api.stream.get(url)
          result = s.httpVersion
          await s.close()
        else: result = (await api.get(url)).httpVersion
      let tardy = seen("open /tardy")
      let request = api.late(twoWay & "/tardy")
      doAssert waitUntil(seen("open /tardy") == tardy + 1)
      doAssert api.version(path = "/reset/102") == "lost"
      doAssert not api.offered
      doAssert (now request) == "HTTP/3"
      doAssert api.offered, "still in backoff, streamed=" & $streamed
      now api.close()
  echo "an endpoint that did not answer was left alone"

proc testRefusals() =
  ## Nor does an endpoint work that resets every request, for whatever reason, unlike one
  ## that answers others on the same connection.
  for (code, outcome) in [("102", "lost"), ("10b", "HTTP/1.1")]:    # an error, not processed
    let path = "/reset/" & code
    proc ask(api: Navi, path: string): string =
      try: result = (now api.post(twoWay & path, body = "b")).httpVersion
      except QuicSubmittedError: result = "lost"
    block:
      let api = client()
      let before = seen("open " & path)
      doAssert api.ask(path) == outcome
      for _ in 1 .. 3: doAssert api.ask(path) == "HTTP/1.1"
      doAssert api.ask("/ok") == "HTTP/1.1"
      doAssert seen("open " & path) == before + 1
      now api.close()
    block:
      let api = client()
      for _ in 1 .. 4:
        doAssert api.ask("/ok") == "HTTP/3"
        doAssert api.ask(path) == outcome
      # But not for good, though a few may fail.
      for _ in 1 .. 3: discard api.ask(path)
      doAssert not api.offered
      now api.close()
  echo "an endpoint that refused everything was left alone"

proc testProducerNotBlamed() =
  ## The endpoint is not at fault if the body was, but still is for what comes later.
  for streamed in [false, true]:
    let api = client()
    for _ in 1 .. 2:
      var why = ""
      try:
        if streamed: discard now api.stream(POST, twoWay & "/never", body = failing(fQuic))
        else: discard now api.post(twoWay & "/never", body = failing(fQuic))
      except CatchableError as e: why = e.msg
      doAssert why.startsWith("the producer broke"), why
    api.config.timeouts.read = 300
    var why = ""
    try: discard now api.get(twoWay & "/never")
    except naviresp.TimeoutError: why = "timeout"       # so it was over h3
    doAssert why == "timeout"
    doAssert (now api.get(twoWay & "/ok")).httpVersion == "HTTP/1.1"
    now api.close()
  echo "an endpoint was not blamed for a body"

proc testAltSvc() =
  ## What an answer over h3 says about h3 counts, however it was asked for, and for the
  ## connection that there is as well.
  for streamed in [false, true]:
    let api = client()
    proc tell(path: string) =
      ## What of the server's answer is of interest here is the Alt-Svc.
      if streamed:
        let s = now api.stream.get(twoWay & path)
        doAssert s.httpVersion == "HTTP/3"
        now s.close()
      else: doAssert (now api.get(twoWay & path)).httpVersion == "HTTP/3"
    proc where(): string = (now api.get(twoWay & "/where")).body
    doAssert where() == $port
    when not isSync:
      let other = api.get(twoWay & "/tardy")
      doAssert waitUntil(seen("open /tardy") == (if streamed: 2 else: 1))
    tell("/moved/" & $hasty)
    doAssert where() == $hasty, "it did not move, streamed=" & $streamed
    when not isSync:
      doAssert (now other).body == "ok", "a request under way was lost"
    doAssert waitUntil(seen("left") == seen("joined") - 1), "the old one was left open"
    tell("/clear")
    doAssert waitUntil(seen("left") == seen("joined")), "left open, streamed=" & $streamed
    doAssert where() == "tcp"
    now api.close()
  when not isSync:             # What fails where it was says nothing of where it is now.
    let api = client(read = 1000)
    privateAccess(typeof(api[]))
    let open = seen("open /never")
    let request = api.get(twoWay & "/never")
    doAssert waitUntil(seen("open /never") == open + 1)
    api.altSvc.record("https", "localhost", port + 1, "h3=\":" & $hasty & "\"")
    request.failure.must(naviresp.TimeoutError, "a request without an answer")
    doAssert api.offered, "the new endpoint was blamed"
    now api.close()
  echo "Alt-Svc was heeded over h3"

proc ws(api: Navi, path: string): auto =
  now api.websocket("wss" & origin[5 .. ^1] & path)

proc testSilentWebSocket() =
  ## The open of a WebSocket ends with a `TimeoutError`, whichever limit there is and
  ## whatever the server leaves out.
  for via in [port, mute, silent]:
    for (connect, read, total) in [(300, 0, 0), (0, 300, 0), (0, 0, 300), (300, 5000, 0),
                                   (5000, 300, 0), (5000, 0, 300)]:
      if via == silent and read == 300: continue     # (which is not for the handshake)
      let api = client(total = total, read = read, http = {H3})
      api.config.timeouts.connect = connect
      let left = seen("left")
      var why = ""
      let ms = timed:
        try: discard now api.websocket("wss://localhost:" & $via & "/never")
        except naviresp.TimeoutError as e: why = e.msg
      doAssert why.len > 0 and ms in 290 .. 1500,
        $via & " " & $(connect, read, total) & ": \"" & why & "\" after " & $ms & " ms"
      if via == port: doAssert waitUntil(seen("left") == left + 1), "left open"
      now api.close()
  echo "a WebSocket open ran into its limits"

proc testOutlivingWebSocket() =
  ## An open WebSocket carries on when its client is closed, as over h1 and h2: it gets all
  ## that the server has for it, for which its connection has to give back window.
  let api = client(http = {H3})
  let socket = api.ws("/much")
  now api.close()
  for i in 1 .. 256:
    let message = now socket.receive()
    doAssert (message.kind, message.data.len) == (wmBinary, 16384), $i
  now socket.close()
  echo "a WebSocket outlived its client"

when defined(useChronos):
  proc testCancelledWebSocket() =
    ## Nothing is left of a WebSocket whose open was cancelled, whether the server has not
    ## sent its SETTINGS yet or no answer.
    for via in [port, mute]:
      let api = client(http = {H3})
      let (joined, left) = (seen("joined"), seen("left"))
      let opening = api.websocket("wss://localhost:" & $via & "/never")
      doAssert waitUntil(if via == port: seen("open /never") == 1
                         else: seen("joined") == joined + 1)
      pause(50)
      now opening.cancelAndWait()
      doAssert opening.cancelled
      doAssert waitUntil(seen("left") == left + 1), "left open: " & $via
      now api.close()
    echo "a WebSocket open was cancelled"

  proc testGivenUpHandshake() =
    ## A connect that is given up in the turn of the event loop in which its handshake ends,
    ## with something to read on the socket. chronos has queued the callback for that by
    ## then, and runs it after the connection is gone (#650). Only AddressSanitizer is sure
    ## to see that.
    for round in 1 .. 5:
      let api = client()
      var opening: Future[QuicConnChronos]
      api.config.tls.verifyCallback = proc(der: string): bool {.gcsafe, raises: [].} =
        for fd in cint(3) .. 63:                  # makes the socket readable, for good
          var kind: cint
          var size = SockLen(sizeof(kind))
          if getsockopt(SocketHandle(fd), SOL_SOCKET, SO_TYPE, addr kind, addr size) == 0 and
             kind == unix.SOCK_DGRAM: discard shutdown(SocketHandle(fd), SHUT_RD)
        os.sleep(120)                             # no timer holds the connection any more
        {.cast(gcsafe).}: callSoon(proc(_: pointer) {.gcsafe, raises: [].} =
          {.cast(gcsafe).}: opening.cancelSoon())
        true
      opening = openConnChronos("localhost", port, "localhost", api.config.tls)
      doAssert waitUntil(opening.finished)
      doAssert opening.cancelled, $round
      now api.close()
    echo "a handshake was given up as it ended"

proc testBrokenWebSocket() =
  ## A connection that fails with the datagram that accepts the WebSocket delivers what it
  ## has, and then its end.
  let api = client(http = {H3})
  for _ in 1 .. 20:
    let socket = api.ws("/broken")
    let ms = timed:
      let hello = now socket.receive()
      doAssert (hello.kind, hello.data) == (wmText, "hello")
      try: doAssert (now socket.receive()).closeCode == 1006
      except IOError: discard
    doAssert ms < 1000, $ms
    now socket.close()
  now api.close()
  echo "a WebSocket saw the end of its connection"

proc testManyWebSockets() =
  ## The thread that a WebSocket of the sync client has ends with it, and leaves no memory:
  ## Nim would keep whatever it had on its Nim heap (#678).
  let api = client(http = {H3})
  proc open(n: int) =
    var sockets: seq[typeof(api.ws(""))]
    for _ in 1 .. n: sockets.add api.ws("/chat")
    for socket in sockets:
      doAssert (now socket.receive()).closeCode == 1000
      now socket.close()
  when defined(linux):
    proc threads(): int =
      for _ in walkDir("/proc/self/task"): inc result
    proc dataKb(): int =
      for line in lines("/proc/self/status"):
        if line.startsWith("VmData:"): return parseInt(line.splitWhitespace()[1])
  open(1)                        # (which also starts the thread that looks names up)
  when defined(linux):
    let before = threads()
    for _ in 1 .. 5: open(4)
    # (Fewer, if one of the case before was still ending.)
    doAssert waitUntil(threads() <= before), $before & " threads became " & $threads()
    let kept = dataKb()
    for _ in 1 .. 25: open(4)
    when not defined(useMalloc):                # which AddressSanitizer runs with
      doAssert dataKb() - kept < 4 * 1024, $(dataKb() - kept) & " KB more"
  now api.close()
  echo "WebSockets left no threads"

when defined(linux):
  type MallInfo {.importc: "struct mallinfo2", header: "<malloc.h>".} = object
    uordblks, hblkhd: csize_t
  proc mallinfo2(): MallInfo {.importc, header: "<malloc.h>".}

proc testUnread() =
  ## What a WebSocket got and nobody received goes with it.
  when defined(linux):           # (under AddressSanitizer there are no such numbers)
    proc used(): int =
      let info = mallinfo2()
      info.uordblks.int + info.hblkhd.int
    let api = client(http = {H3})
    var before = 0
    for round in 1 .. 6:
      let socket = api.ws("/much")
      pause(500)
      now socket.close()
      if round == 1: before = used()
    doAssert used() - before < 1_000_000, $(used() - before) & " bytes are left"
    now api.close()
  echo "what nobody received was freed"

when isSync:
  var handed: WsH3Pump             # past the end of the thread that opened it

  proc openAndEnd() {.thread.} =
    {.cast(gcsafe).}:
      let api = client(http = {H3})
      handed = openWsH3("localhost", port, "localhost", api.config.tls, "/chat", @[]).pump
      for _ in 1 .. 50: handed.wsSend(repeat('p', 100), control = true, 0)   # does not wait
      api.close()

proc testEndedThread() =
  ## The thread that opened a WebSocket may end before the one that drives it is done with
  ## what it was given. Nothing of what they share is lost with it. (The `WebSocket` itself
  ## is: Nim has it on the heap of the thread.) Without GLIBC_TUNABLES, see hostile.sh, the
  ## memory of an ended thread is still there, and nothing shows.
  when isSync:
    for _ in 1 .. 5:
      var thread: Thread[void]
      createThread(thread, openAndEnd)
      joinThread(thread)
      doAssert handed.wsRecv().len > 0
      handed.wsClose()
  echo "a WebSocket outlived its thread"

proc testFork() =
  ## A child process has none of its parent's threads, which a WebSocket of the sync client
  ## needs.
  when isSync:
    let api = client(http = {H3}, read = 5000)
    proc chat(api: Navi) =
      let socket = api.ws("/chat")
      doAssert socket.receive().closeCode == 1000
      socket.close()
    api.chat()
    let open = api.ws("/chat")                     # the parent's, whatever the child does
    # What is to wake the parent, which waits for its own thread to send, wakes no child.
    let busy = api.ws("/chat")
    var children: seq[Pid]
    for _ in 1 .. 4:
      let child = fork()
      if child == 0:
        busy.close()
        exitnow(0)
      children.add child
    var status: cint
    for child in children:
      while waitpid(child, status, WNOHANG) == 0:
        let ms = timed: busy.send(repeat('x', 60_000))
        doAssert ms < 500, "a send took " & $ms & " ms"
    busy.close()
    let child = fork()
    if child == 0:
      try:
        var why = ""
        try: discard open.receive()
        except IOError: why = "not ours"
        if why.len == 0: exitnow(2)
        open.close()
        let own = client(http = {H3})
        for _ in 1 .. 2: own.chat()
        own.close()
        exitnow(0)
      except CatchableError: exitnow(1)
    if not waitUntil(waitpid(child, status, WNOHANG) == child, 20_000):
      discard kill(child, SIGKILL)
      discard waitpid(child, status, 0)
    doAssert status == 0, "the child: " & $status
    doAssert open.receive().closeCode == 1000
    open.close()
    api.chat()
    api.close()
  echo "a child process opened WebSockets"
proc testExpiry() =
  ## A connection that was idle for `idleConnTimeout` is closed: by itself on async, with
  ## the next request to any origin on sync.
  let api = client(idle = 300)
  api.served("/ok")
  api.served("/ok")
  doAssert (seen("joined"), seen("left")) == (1, 0)
  when isSync:
    pause(500)
    doAssert (now api.get(twoWay & "/ok")).body == "ok"
    doAssert waitUntil(seen("left") == 1)
    doAssert seen("joined") == 2                 # (the other origin's)
  else:
    doAssert waitUntil(seen("left") == 1)
  let before = seen("joined")
  api.served("/ok")
  doAssert seen("joined") == before + 1
  now api.close()
  echo "idle connections were closed"

proc testDropped() =
  ## A client that is dropped without `close` closes its connections.
  proc one() = client().served("/ok")
  one()
  doAssert waitUntil(block:
    GC_fullCollect()
    seen("left") == 1)
  echo "a dropped client closed its connection"

when not isSync:
  proc testSlowHandshake() =
    ## A connection is there for its first request, though the handshake took longer than
    ## `idleConnTimeout`, or the event loop is slow to get to the request.
    for line in lines(getEnv("NAVI_H3_HANDLES_LOG")):
      if line.startsWith("pid "):
        let pid = Pid(parseInt(line[4 .. ^1]))
        let api = client(idle = 100)
        doAssert kill(pid, SIGSTOP) == 0
        let r = api.get(origin & "/ok")
        try: pause(700)
        finally: discard kill(pid, SIGCONT)
        doAssert (now r).httpVersion == "HTTP/3"
        now api.close()
    var done = false
    proc hog() {.async.} =
      while not done:
        os.sleep(60)
        await sleepAsync(when defined(useChronos): chronos.milliseconds(1) else: 1)
    let hogging = hog()
    for i in 0 ..< 40:
      let api = client(idle = 1)
      # In use, so that the task which looks for idle connections runs all along.
      let busy = now api.stream(GET, twoWay & "/drip")
      doAssert (now api.get(origin & "/ok")).httpVersion == "HTTP/3", $i
      now busy.close()
      now api.close()
    done = true
    now hogging
    doAssert seen("joined") == 81
    echo "new connections saw their first request"

when not isSync and not defined(useChronos):
  proc testNestedLoop() =
    ## As testSlowHandshake: std/asyncdispatch runs its timers only between two rounds of
    ## callbacks, unless a callback runs the event loop itself, as any `waitFor` does.
    var done = false
    var depth = 0
    proc turn() {.gcsafe.} =
      {.cast(gcsafe).}:
        if done or depth >= 40: return
        inc depth
        os.sleep(30)                  # the next look for idle connections is due
        callSoon(turn)
        try: poll(0)
        except ValueError: discard
        dec depth
    proc hog() {.async.} =
      while not done:
        callSoon(turn)
        await sleepAsync(1)
    for i in 0 ..< 5:
      done = false
      let api = client(idle = 1)
      let busy = now api.stream(GET, twoWay & "/drip")
      let hogging = hog()
      let r = now api.get(origin & "/ok")
      done = true
      doAssert r.httpVersion == "HTTP/3", $i & " " & r.httpVersion
      now hogging
      now busy.close()
      now api.close()
    doAssert seen("joined") == 10, $seen("joined")
    echo "nested loops saw their first request"

let all = commandLineParams()
template run(name: untyped) =
  if all == ["--list"]: echo astToStr(name)
  elif all.len == 0 or astToStr(name) in all: name()

run testEarlyAnswer
run testLostTail
run testHoard
run testBusyProducer
run testProducerFails
run testLargeAnswer
run testFlood
run testMalformed
run testLargeField
run testCriticalStreams
run testErrors
run testKeyedPost
run testBegun
run testStuck
run testNoContent
run testUnwilling
run testUsedUp
run testAbandoned
run testSlowUpload
run testFailedSubmits
run testFailedWrite
run testInterim
run testFatFields
run testCappedDrip
run testPassedBodies
run testCapChanges
run testRefusedBody
run testLateError
run testIdle
when not isSync: run testBlockedLoop
run testUnanswered
run testRefusals
run testProducerNotBlamed
run testAltSvc
run testSilentWebSocket
run testOutlivingWebSocket
run testBrokenWebSocket
when defined(useChronos):
  run testCancelledWebSocket
  run testGivenUpHandshake
run testManyWebSockets
run testUnread
run testEndedThread
run testFork
run testExpiry
run testDropped
when not isSync: run testSlowHandshake
when not isSync and not defined(useChronos): run testNestedLoop
