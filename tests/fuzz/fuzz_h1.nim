## Fuzz target: the HTTP/1.1 response parser (untrusted bytes from a server).
##
## The first byte sets the options, the rest is what the server sends. It goes through the
## parser in one piece, in many, and as a stream, and all three must agree: a difference
## means that a response depends on how TCP cut it.
import navi/proto/h1
import navi/core/[headers, response]
include ./fuzzlib

type Outcome = object
  ok, done, reusable, ready: bool
  status: int
  reason, body: string
  headers, trailers: seq[(string, string)]

proc fields(h: Headers): seq[(string, string)] =
  for k, v in h.pairs: result.add (k, v)

proc parse(wire: string, seed: int, split, streaming, head: bool, cap: int): Outcome =
  var p = initH1Parser(streaming = streaming, headRequest = head)
  var limited = false
  try:
    template take(piece: string) =
      p.feed(piece)
      if p.headersReady and not limited:       # as the engine does
        limited = true
        if not streaming: p.limitBody(cap)
      if streaming: result.body.add p.takeBody()
    if split:
      for piece in wire.slices(seed): take(piece)
    else: take(wire)
    p.eof()
    result.ok = true
  except ValueError, HeaderTooLargeError, ResponseTooLargeError:
    return                                     # (the body up to there may differ)
  result.done = p.finished
  result.ready = p.headersReady
  result.reusable = p.keepAliveAfter
  let resp = p.toResponse()
  if not streaming: result.body = resp.body
  result.status = resp.status
  result.reason = resp.reason
  result.headers = resp.headers.fields
  result.trailers = resp.trailers.fields

fuzzMain:
  var cur = Cursor(data: input)
  let opts = cur.nextByte
  let head = (opts and 1) != 0
  let cap = if (opts and 2) != 0: 64 else: 0
  let wire = input.substr(1)
  let seed = splitSeed(input)
  let whole = parse(wire, seed, split = false, streaming = false, head = head, cap = cap)
  let pieces = parse(wire, seed, split = true, streaming = false, head = head, cap = cap)
  doAssert whole == pieces, "the split changes the response:\n" & $whole & "\n" & $pieces
  if whole.ok:
    let streamed = parse(wire, seed, split = true, streaming = true, head = head, cap = 0)
    doAssert whole == streamed, "streaming changes the response:\n" & $whole & "\n" & $streamed
    if whole.ready:
      doAssert whole.status in 200 .. 999, "status " & $whole.status
      for (k, v) in whole.headers & whole.trailers:
        doAssert not hasCtlChars(k) and not hasCtlChars(v), "control character in a field"
      if head: doAssert whole.body.len == 0, "a response to HEAD has a body"
    if cap > 0: doAssert whole.body.len <= wireCap(cap), "body over the cap"
    if whole.reusable: doAssert whole.done, "reusable before the response has ended"
