## Fuzz target: the HTTP/1.1 response parser (untrusted bytes from a server).
##
## The first byte sets the options, the rest is what the server sends. Whatever that is:
##
## - in one piece, in many and as a stream it gives the same response: a difference means
##   that a response depends on how TCP cut it
## - a response has one framing and the length it declares, and a connection is reused only
##   if that leaves no doubt where the next response begins, and nothing is left over
## - a body stays within its cap, and there are no control characters in fields
import std/strutils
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

proc values(r: Outcome, name: string): seq[string] =
  for (k, v) in r.headers:
    if cmpIgnoreCase(k, name) == 0: result.add v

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

proc checkFraming(r: Outcome) =
  ## For a response that may have a body. What two recipients frame differently is how
  ## responses are smuggled (RFC 9112 6.3, 11.2).
  let lengths = r.values("content-length")
  let codings = r.values("transfer-encoding")
  let chunked = "chunked" in codings.join(",").toLowerAscii
  doAssert not (chunked and lengths.len > 0), "both chunked and a Content-Length"
  for length in lengths:
    doAssert length == lengths[0], "two lengths"
    doAssert length.len > 0 and length.allCharsInSet(Digits), "not a length"
  if r.done and lengths.len > 0:
    doAssert r.body.len == parseInt(lengths[0]), "not the length that it declares"
  if r.reusable and not chunked:
    doAssert lengths.len > 0 and codings.len == 0, "reusable, but its end is in doubt"

fuzzMain:
  var cur = Cursor(data: input)
  let opts = cur.nextByte
  let head = (opts and 1) != 0
  let cap = if (opts and 2) != 0: 64 else: 0
  var wire = input.substr(1)
  # An encoded body may take more than any input brings.
  if (opts and 28) == 4: wire.add repeat('a', wireCap(64) + 1)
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
      if head or whole.status in [204, 304]:
        doAssert whole.body.len == 0, "a body where there is none"
      else: whole.checkFraming()
    if cap > 0:
      let encoded = whole.values("content-encoding").len > 0
      doAssert whole.body.len <= (if encoded: wireCap(cap) else: cap), "body over the cap"
    if whole.reusable:
      doAssert whole.done, "reusable before the response has ended"
      let more = parse(wire & "x", seed, split = false, streaming = false, head = head, cap = cap)
      doAssert not more.reusable, "reusable with bytes left over"
