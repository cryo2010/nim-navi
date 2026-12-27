## What an h3 server can do to a client at the wrong moment, or over and over. Built and
## run by hostile.sh with -d:useSync, -d:useAsync or -d:useChronos, against
## hostile_origin.py on NAVI_H3_HANDLES_PORT. `--list` prints the names of the tests, any
## of which may be given as arguments.
include ./clients

let relayed = port + 2         # hostile_origin.py's relay, which loses what /hole wants lost
let lossy = port + 3           # and the one that loses every eighth datagram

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
  let api = client(via = relayed)
  let other = client()
  api.served("/ok")
  for body in [bBuffered, bProduced]:
    for trailers in [initHeaders(), initHeaders({"x-sum": "1"})]:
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
  doAssert seen("foreign /hole") == 0, "somebody else's bytes"
  doAssert seen("reset /hole") == 0
  now api.close()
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
  fQuic = "QuicSubmittedError: the producer broke"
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
  api.served("/ok")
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
  let r = now api.get(twoWay & "/ok")
  doAssert (r.httpVersion, r.body) == ("HTTP/3", "ok")
  when not isSync: doAssert seen("joined") == connections + 1, "the connection was lost"
  now api.close()
  echo "a producer that failed ended its request"

proc testLargeAnswer() =
  ## A buffered response larger than the stream's flow-control window (8 MiB).
  let api = client(read = 3000)
  const size = 20_000_000
  let r = now api.get(origin & "/give/" & $size)
  doAssert (r.httpVersion, r.body.len) == ("HTTP/3", size)
  now api.close()
  echo "a large response arrived"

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
