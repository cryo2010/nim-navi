## The body of the targets `client` and `client-chronos`, which `include` it after they have
## imported their client and defined `prepareLoop`, `turnLoop(ms)` and `pauseMs(ms)`.
##
## A real client makes up to four calls, over a local socket, to a scripted server in the
## same thread. The input: two bytes of options, the number of calls, three bytes for each
## call, and then what the server sends, one part per connection. The server's part is plain
## text, in which the byte 0xff makes the next one an instruction:
##
##     r  wait for a whole request          h  wait for its head only
##     p  let the client take what is there c  close; the next connection takes the next part
##     x  close without reading, a reset    f  end of sending, but go on reading, then as c
##     s  send nothing more, and stay       i  the number of the request, as ~012~
##     a  the Sec-WebSocket-Accept          b  and a number n: n * 64 bytes of filler
##     g  and a number: a whole good answer, of a length and framing that depend on it
##     k  and a number: the same, cut short, and close
##     t  a byte at every turn, for as long as the client is there
##     v  the head of an event stream       e  one event
##     m  and a number: a WebSocket message, of a length and in fragments that depend on it
##
## Whatever the server sends:
##
## - every call ends, in time, with an answer or a documented error
## - what comes out of a call belongs to its last request, not to an earlier one (`i`)
## - a good answer comes out whole, if nothing else came on that connection before (`g`), in
##   time if there is no limit, and one that is cut short is an error (`k`)
## - a limit on the time of a request ends it, whatever keeps coming (`t`)
## - no more requests than the limits on redirects and retries allow, and a POST only again
##   if the server asked for that
## - no event is missing between two others, nor at the end of a connection (`e`), and the
##   messages of a WebSocket are those that the server sent, in order (`m`)
## - no more idle connections than the limit allows
## - a connection on which the framing went wrong is closed, and not used again
## - each request is well-formed, its body whole, and no credentials go to another host
## - each WebSocket frame is well-formed, and the messages are those that were sent, in order
## - no descriptor stays open
import std/[base64, monotimes, options, sequtils, strutils, tables, times]
from navi/proto/ws import acceptFor
include ./fuzzlib
import ./localpeer

const
  patience = initDuration(seconds = 8)
    ## For what takes some milliseconds, however busy the machine is. Below libFuzzer's
    ## -timeout, so that the message says what did not end.
  home = "a.test"
  ownSecret = "the-callers-own"
  configSecret = "the-configs-own"
  mostEvents = 6
  unblank = [(" ", ""), ("\t", ""), ("\r", ""), ("\n", "")]
  controls = {'\0' .. '\x08', '\n' .. '\x1f', '\x7f'}

type
  ProducerError = object of CatchableError      ## the caller's own

  OpKind = enum
    opText, opWaitRequest, opWaitHead, opPause, opClose, opReset, opHalfClose, opSilence,
    opNumber, opAccept, opGood, opCut, opTrickle, opEventHead, opEvent, opMessage
  Op = object
    kind: OpKind
    text: string
    n: int

  Asked = object
    ## A request as the server sees it.
    serial: int                  ## over all connections, from 1
    call: int
    verb, host: string
    headers: Table[string, string]
    complete: bool

  Link = ref object
    ## A connection, at the server.
    peer: Peer
    script: seq[Op]
    at: int                      ## the next step in it
    pause: int
    inbox: string
    asked: seq[Asked]
    taken: int                   ## the requests that the script has waited for
    good: int                    ## how many good answers it has sent
    exact: bool                  ## ... and nothing else
    spoilt: bool                 ## the answer said to close, or more than an answer came
    tunnel: bool                 ## it carries WebSocket frames now, or TLS, if `opaque`
    opaque: bool
    message: string              ## of the WebSocket, as far as it has come
    inMessage, closing: bool
    sent: string                 ## all that it has sent in text
    events: seq[int]             ## ... and the events
    messages: seq[string]        ## ... and the WebSocket messages, as long as all is known
    noisy: bool                  ## text came between those, so that not all is known
    ended: bool                  ## it has closed, and not because the client had
    trickled: int

  Call = ref object
    n, kind, how, size: int
    fut: Future[void]
    cancel: CancelToken
    error: ref CatchableError
    answered: bool
    response: Response
    given: int                   ## of the upload
    ended: bool                  ## the upload has come to its end
    early: bool                  ## the caller has left before the end of the body
    last: int                    ## the serial of its last request that the server got
    lastLink: Link
    requests, posts: int         ## how many the server got
    again: int                   ## those that may be sent again whatever the limits
    messages: seq[string]        ## what it has got over its WebSocket,
    texts: seq[string]           ## and what it has sent
    lastId: string               ## of the last event that it got
    ids: seq[string]             ## ... and of each
    stepsLeft: int               ## until it is cancelled, or -1
    events: seq[string]

  Session = ref object
    client: Navi
    parts: seq[seq[Op]]          ## one for each connection
    links: seq[Link]
    calls: seq[Call]
    serial: int
    good: Table[int, string]     ## the body of the good answer to a request
    said: string                 ## all that the server has sent, but for the good answers
    saidBy: Table[string, string]      ## ... by host
    cap: int
    cut: Table[int, bool]        ## the requests whose answer was cut short
    redirects, attempts: int     ## how many one call may make
    digest, replays: bool
    timed: bool                  ## there is a limit on a request or an attempt
    patient: bool                ## there is none at all, so that no good answer is late
    unread: bool                 ## there is none on a read. Then the server closes what has
                                 ## come to a standstill, by the turns and not by the clock.
    stuck: int                   ## for how many turns nothing has moved
    moved: bool
    lastEvent: int

# --- what the server sends ------------------------------------------------

proc parseScript(text: string): seq[seq[Op]] =
  result.add @[]
  var literal = ""
  var bulk = 500_000             # of filler, or a long input would take too long
  template flush() =
    if literal.len > 0:
      # The mark of a number comes from the server only, so that there is no mistaking it.
      # Any other `~` stays: it is the length of a longer WebSocket frame, too.
      for k in 0 .. literal.high:
        if literal[k] in {'~', '#'} and (k == literal.high or literal[k + 1] in Digits):
          literal[k] = '-'
      result[^1].add Op(kind: opText, text: move literal)
    literal = ""
  var i = 0
  template number(): int =
    inc i
    (if i < text.len: text[i].ord else: 0)
  while i < text.len:
    if text[i] != '\xff': literal.add text[i]
    else:
      inc i
      let what = if i < text.len: text[i] else: 'c'
      if what == 'b':
        let n = min(number() * 64, bulk)
        bulk -= n
        for k in 0 ..< n: literal.add char(ord('a') + k mod 23)
      elif what == '\xff': literal.add what
      else:
        flush()
        let kind = case what
          of 'r': opWaitRequest
          of 'h': opWaitHead
          of 'p': opPause
          of 'x': opReset
          of 'f': opHalfClose
          of 's': opSilence
          of 'i': opNumber
          of 'a': opAccept
          of 'g': opGood
          of 'k': opCut
          of 't': opTrickle
          of 'v': opEventHead
          of 'e': opEvent
          of 'm': opMessage
          else: opClose
        result[^1].add Op(kind: kind, n: if kind in {opGood, opCut, opMessage}: number() else: 0)
        if kind in {opClose, opReset, opHalfClose, opSilence, opCut}: result.add @[]
    inc i
  flush()

proc mark(serial: int): string = "~" & align($(serial mod 1000), 3, '0') & "~"

proc goodAnswer(how, serial: int, verb: string): tuple[wire, body: string] =
  ## A response with nothing wrong about it. Without a length of its own, the caller has to
  ## close the connection.
  result.body = mark(serial)
  for k in 0 ..< (how shr 3) * 100: result.body.add char(ord('A') + (k + serial) mod 26)
  result.wire = "HTTP/1.1 200 OK\r\nX-N: " & mark(serial) & "\r\n"
  let framing = how and 3
  case framing
  of 0, 1:
    if framing == 1: result.wire.add "Connection: close\r\n"
    result.wire.add "Content-Length: " & $result.body.len & "\r\n\r\n"
  of 2: result.wire.add "Transfer-Encoding: chunked\r\n\r\n"
  else: result.wire.add "Connection: close\r\n\r\n"
  if verb == "HEAD": result.body = ""
  elif framing == 2:
    let half = result.body.len div 2
    for part in [result.body.substr(0, half - 1), result.body.substr(half)]:
      result.wire.add toHex(part.len, 4) & "\r\n" & part & "\r\n"
    result.wire.add "0\r\n\r\n"
  else: result.wire.add result.body

proc frame(opcode: int, payload: string, fin: bool): string =
  result.add char(opcode or (if fin: 128 else: 0))
  if payload.len < 126: result.add char(payload.len)
  else: result.add char(126) & char(payload.len shr 8) & char(payload.len and 255)
  result.add payload

proc goodMessage(how, number: int): tuple[wire, data: string] =
  ## A WebSocket message in one to four frames, with a ping between them.
  result.data = "<" & $number & ">"
  for k in 0 ..< (how shr 3) * 40: result.data.add char(ord('a') + (k + number) mod 26)
  let parts = 1 + (how and 3)
  let size = result.data.len div parts
  for k in 0 ..< parts:
    let last = k == parts - 1
    let part = result.data.substr(k * size, if last: result.data.high else: (k + 1) * size - 1)
    result.wire.add frame(if k > 0: 0 elif (how and 4) != 0: 2 else: 1, part, last)
    if not last: result.wire.add frame(9, "", fin = true)

# --- what the server receives ---------------------------------------------

proc uploaded(call, at: int): char = char(ord('a') + (call * 5 + at) mod 26)

proc checkUpload(c: Call, body: string, whole: bool) =
  for i, ch in body: doAssert ch == uploaded(c.n, i), "an upload is garbled"
  if whole:
    doAssert body.len == 0 or body.len == c.given and c.ended,
      "an upload of " & $c.given & " bytes ends at " & $body.len

proc noisy(s: Session, c: Call): bool =
  ## Whether the server has sent the call other text than events.
  for l in s.links:
    if l.asked.len > 0 and l.asked[^1].call == c.n and l.noisy: return true

proc noteHead(s: Session, l: Link, head: string) =
  ## Check the head of a request, and keep what matters of it.
  doAssert not l.spoilt, "a connection is used again that was not to be"
  let lines = head.split("\r\n")
  let parts = lines[0].split(' ')
  doAssert parts.len == 3 and parts[2] == "HTTP/1.1", "a garbled request: " & lines[0].escape
  inc s.serial
  var a = Asked(serial: s.serial, verb: parts[0], call: -1)
  doAssert a.verb in ["GET", "HEAD", "POST"], "a garbled request: " & lines[0].escape
  doAssert parts[1].startsWith("/") or parts[1].startsWith("?"), "a target " & parts[1].escape
  doAssert not parts[1].contains(controls), "a target " & parts[1].escape
  for line in lines[1 .. ^1]:
    let colon = line.find(':')
    doAssert colon > 0, "a garbled field: " & line.escape
    let name = line[0 ..< colon].toLowerAscii
    # Elsewhere it goes back to the one that it came from: the id of an event, a nonce.
    if name in ["cookie", "host"]: doAssert not line.contains(controls), line.escape
    doAssert name notin a.headers or name notin ["host", "content-length",
      "transfer-encoding", "x-call", "authorization"], "two fields " & name
    a.headers[name] = line.substr(colon + 1).strip
  a.host = a.headers.getOrDefault("host").toLowerAscii
  a.host.removeSuffix(":80")
  a.call = parseInt(a.headers.getOrDefault("x-call", "-1"))
  doAssert a.call in 0 .. s.calls.high, "a request of no call"
  let c = s.calls[a.call]
  c.last = a.serial
  c.lastLink = l
  inc c.requests
  if c.kind != 8 or (c.how and 1) == 0:      # (an event stream comes back for ever)
    let hops = 1 + min(s.redirects, s.said.toLowerAscii.count("location"))
    let asks = if s.digest and "igest" in s.said: 2 else: 1
    # One on a used connection may go out again on another: the server may just have closed it.
    if l.asked.len > 0 and s.replays: inc c.again
    let most = hops * asks * s.attempts + c.again
    doAssert c.requests <= most, $c.requests & " requests, but " & $most & " are allowed"
  if a.verb == "POST" and (c.how and 16) == 0:
    inc c.posts
    doAssert c.posts <= 1 + s.said.count("307") + s.said.count("308") + s.said.count("401"),
      "a POST is sent again that the server may have carried out"
  if a.host != home:
    doAssert "authorization" notin a.headers, "credentials go to " & a.host
    for secret in [ownSecret, encode("u:" & configSecret), configSecret]:
      # The fuzzer finds out about them, and then the server may say them itself.
      doAssert secret notin head or secret in s.said, "credentials go to " & a.host
  if a.verb != "POST":
    doAssert "transfer-encoding" notin a.headers and "content-length" notin a.headers,
      "a " & a.verb & " with a body"
  if c.kind == 8 and c.lastId.len > 0 and
     (s.said.count("id") == 1 or not s.noisy(c)):          # no other could have come
    doAssert a.headers.getOrDefault("last-event-id") == c.lastId, "the last event is not named"
  if (c.how and 8) == 0 and "omain" notin s.said.toLowerAscii:      # the jar's, each for its host
    for cookie in a.headers.getOrDefault("cookie").split("; "):
      # Without the blanks, for a header line that was folded.
      doAssert cookie.substr(cookie.find('=') + 1).multiReplace(unblank) in
        s.saidBy.getOrDefault(a.host).multiReplace(unblank),
        "the cookie " & cookie.escape & " goes to " & a.host
  l.asked.add a

proc takeRequest(s: Session, l: Link): bool =
  ## Take one more request out of the inbox, or its head, if it is there.
  if l.asked.len == 0 or l.asked[^1].complete:
    if l.inbox.len > 0 and l.inbox[0] == '\x16':    # a redirect to https
      l.tunnel = true
      l.opaque = true
      return false
    let ends = l.inbox.find("\r\n\r\n")
    if ends < 0: return false
    s.noteHead(l, l.inbox.substr(0, ends - 1))
    l.inbox = l.inbox.substr(ends + 4)
  template a(): untyped = l.asked[^1]
  let c = s.calls[a.call]
  if "upgrade" in a.headers:
    a.complete = true
    l.tunnel = true
    return false
  let length = a.headers.getOrDefault("content-length")
  if "transfer-encoding" in a.headers:
    doAssert a.headers["transfer-encoding"] == "chunked" and length.len == 0
    var at = 0
    var body = ""
    while true:
      let eol = l.inbox.find("\r\n", at)
      if eol < 0: break
      let size = parseHexInt(l.inbox.substr(at, eol - 1))
      if size == 0:
        let ends = l.inbox.find("\r\n\r\n", eol)
        if ends < 0: break
        c.checkUpload(body, whole = true)
        l.inbox = l.inbox.substr(ends + 4)
        a.complete = true
        return true
      if l.inbox.len < eol + 4 + size: break
      doAssert l.inbox[eol + 2 + size] == '\r' and l.inbox[eol + 3 + size] == '\n'
      body.add l.inbox.substr(eol + 2, eol + 1 + size)
      at = eol + 4 + size
    c.checkUpload(body, whole = false)
  else:
    let size = if length.len > 0: parseInt(length) else: 0
    if l.inbox.len < size:
      c.checkUpload(l.inbox, whole = false)
      return false
    c.checkUpload(l.inbox.substr(0, size - 1), whole = true)
    l.inbox = l.inbox.substr(size)
    a.complete = true
    return true

proc takeFrame(s: Session, l: Link): bool =
  ## Check the next WebSocket frame of the client, if it is there.
  template b(i: int): int = l.inbox[i].ord
  if l.inbox.len < 2: return
  let c = s.calls[l.asked[^1].call]
  let opcode = b(0) and 15
  let fin = b(0) >= 128
  doAssert not l.closing, "a frame after the close"
  doAssert (b(0) and 0x70) == 0 and opcode in [0, 1, 2, 8, 9, 10], "a garbled frame"
  doAssert b(1) >= 128, "a frame without a mask"
  var size = b(1) and 127
  var head = 2
  if size >= 126:
    doAssert opcode < 8
    head = if size == 126: 4 else: 10
    if l.inbox.len < head: return
    size = 0
    for i in 2 ..< head: size = size shl 8 or b(i)
  if l.inbox.len < head + 4 + size: return
  var payload = l.inbox.substr(head + 4, head + 3 + size)
  for i in 0 ..< size: payload[i] = char(payload[i].ord xor b(head + i mod 4))
  l.inbox = l.inbox.substr(head + 4 + size)
  if opcode >= 8:
    doAssert fin
    l.closing = opcode == 8
    if opcode == 10: doAssert payload in s.said, "a pong that answers no ping"
    return true
  doAssert l.inMessage == (opcode == 0), "the fragments of two messages mix"
  l.message.add payload
  l.inMessage = not fin
  if fin:
    doAssert c.texts.len > 0 and c.texts[0] == l.message, "not the message that was sent"
    c.texts.delete(0)
    l.message = ""
  true

proc hear(s: Session, l: Link) =
  let news = l.peer.hear()
  if news.len > 0: s.moved = true
  l.inbox.add news
  while not l.tunnel and s.takeRequest(l): discard
  if l.opaque: l.inbox = ""
  elif l.tunnel:
    while s.takeFrame(l): discard

# --- the server -----------------------------------------------------------

proc say(s: Session, l: Link, text: string) =
  if text.len == 0: return
  if l.exact and l.good > 0 and l.good == l.asked.len: l.spoilt = true
  l.exact = false
  s.said.add text
  l.sent.add text
  if l.asked.len > 0: s.saidBy.mgetOrPut(l.asked[^1].host, "").add text
  l.peer.say(text)

proc serve(s: Session, l: Link) =
  ## Go on in the script of a connection, until it has to wait.
  if l.peer.closed: return
  s.hear(l)
  l.peer.flush()
  if l.pause > 0:
    dec l.pause
    return
  while l.at < l.script.len:
    let op = l.script[l.at]
    if op.kind notin {opWaitHead, opWaitRequest, opSilence}: s.moved = true
    case op.kind
    of opText:
      s.say(l, op.text)
      l.noisy = true
    of opWaitHead, opWaitRequest:
      if l.asked.len <= l.taken or
         op.kind == opWaitRequest and not l.asked[l.taken].complete:
        # One that will never send anything more.
        if l.peer.ended or l.tunnel: l.peer.close()
        return
      if op.kind == opWaitRequest: inc l.taken
    of opPause:
      l.pause = 3
      inc l.at
      return
    of opClose, opHalfClose:
      if l.peer.unsent > 0 and not l.peer.ended: return
      if op.kind == opHalfClose and not l.peer.ended:
        l.peer.endSending()
        return                                 # ... and read on, until the client closes
      l.ended = not l.peer.ended
      l.peer.close()
      return
    of opReset:
      l.peer.close()
      return
    of opSilence:
      if l.peer.ended: l.peer.close()
      return
    of opNumber: s.say(l, mark(if l.asked.len > 0: l.asked[^1].serial else: 0))
    of opAccept:
      if l.asked.len > 0:
        s.say(l, acceptFor(l.asked[^1].headers.getOrDefault("sec-websocket-key")))
    of opTrickle:
      if l.asked.len > 0 and not l.peer.ended and (l.trickled < 100 or
         s.timed and s.calls[l.asked[^1].call].kind <= 5):       # which has to end
        inc l.trickled
        s.say(l, "x")
        return
    of opEventHead:
      if l.asked.len > 0:
        let first = l.sent.len == 0 and l.asked.len == 1
        s.say(l, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" &
                 "Connection: close\r\n\r\n")
        if not first: l.noisy = true
    of opEvent:
      inc s.lastEvent
      l.events.add s.lastEvent                 # (the blank lines end what came before)
      s.say(l, "\n\nid: " & $s.lastEvent & "\ndata: #" & $s.lastEvent & "#\n\n")
    of opMessage:
      if l.tunnel and not l.opaque:
        let clean = if l.messages.len > 0: not l.noisy
                    else: l.sent.endsWith("\r\n\r\n") and l.sent.count("\r\n\r\n") == 1
        let (wire, data) = goodMessage(op.n, l.messages.len)
        s.say(l, wire)
        if clean:
          l.messages.add data
          l.noisy = false
    of opCut:
      if l.asked.len > 0:
        let a = l.asked[^1]
        let (wire, body) = goodAnswer(op.n and not 1, a.serial, a.verb)       # (0 or 2)
        if (op.n and 2) == 0 and body.len > 0:
          let clean = l.exact and a.complete and l.good == l.asked.len - 1
          if clean: s.cut[a.serial] = true
          s.say(l, wire.substr(0, wire.high - 1 - op.n mod body.len))
      l.script.setLen(l.at + 1)
      l.script.add Op(kind: opClose)
    of opGood:
      if l.asked.len > 0:
        let a = l.asked[^1]
        let (wire, body) = goodAnswer(op.n, a.serial, a.verb)
        let clean = l.exact and a.complete and l.good == l.asked.len - 1
        s.say(l, wire)
        if clean:
          l.exact = true
          s.good[a.serial] = body
          l.spoilt = (op.n and 3) == 1         # it has said so, if not done it
        inc l.good
        if (op.n and 3) == 3:                  # its end is that of the connection
          l.script.setLen(l.at + 1)
          l.script.add Op(kind: opClose)
    inc l.at
  # The end of the input: as a close.
  if l.peer.unsent == 0 or l.peer.ended:
    l.ended = not l.peer.ended
    l.peer.close()

proc turn(s: Session, ms = 0) =
  ## One turn of the server, and one of the event loop.
  s.moved = false
  while true:
    let peer = acceptPeer()
    if peer == nil: break
    let k = s.links.len
    s.moved = true
    s.links.add Link(peer: peer, exact: true, script: if k < s.parts.len: s.parts[k] else: @[])
  for l in s.links: s.serve(l)
  if s.moved: s.stuck = 0
  elif ms > 0: inc s.stuck
  if s.unread and s.stuck > 30:
    s.stuck = 0
    for l in s.links: l.peer.close()
  for c in s.calls:
    # An event stream reconnects for ever, but the script has an end.
    if c.kind == 8 and s.links.len > s.parts.len: c.cancel.cancel()
    if c.stepsLeft > 0:
      dec c.stepsLeft
      if c.stepsLeft == 0: c.cancel.cancel()
  turnLoop(ms)

template until(s: Session, what: string, cond: untyped) =
  let ends = getMonoTime() + patience
  var looks = 0
  while not cond:
    doAssert getMonoTime() < ends, what
    inc looks
    s.turn(if looks < 50: 0 else: 1)           # mostly it only takes a few turns

# --- the calls --------------------------------------------------------------

proc produce(c: Call): string =
  ## The next part of the upload.
  if c.given >= c.size:
    c.ended = true
    return ""
  for _ in 1 .. min(700, c.size - c.given):
    result.add uploaded(c.n, c.given)
    inc c.given

proc producer(c: Call): AsyncBodyProducer =
  result = proc(): Future[string] {.async.} =
    if (c.how and 4) != 0: await pauseMs(0)
    if (c.how and 2) != 0 and c.given > 1000: raise newException(ProducerError, "no more")
    return c.produce()

proc buffered(c: Call): string =
  while not c.ended: result.add c.produce()

proc readStream(c: Call, sr: StreamResponse) {.async.} =
  ## Read a streamed response to its end, or not.
  c.response = Response(status: sr.status, reason: sr.reason, headers: sr.headers)
  var chunks = 0
  while true:
    let chunk = await sr.readChunk()
    if chunk.len == 0: break
    c.response.body.add chunk
    inc chunks
    if (c.how and 1) != 0 and chunks == 2:
      c.early = true
      await sr.close()
      return
  c.response.trailers = sr.trailers
  c.answered = true

proc useWebSocket(s: Session, c: Call, target: string, h: Headers) {.async.} =
  let ws = await s.client.websocket("ws" & target.substr(4), headers = h,
    maxMessageBytes = (if (c.how and 1) != 0: 1000 else: 0),
    keepAlive = (if (c.how and 2) != 0: 3 else: 0))
  try:
    var plan = c.size div 64
    for step in 1 .. 4:
      case plan and 3
      of 0:
        let text = "m" & $step & repeat('x', c.how)
        c.texts.add text
        await ws.send(text)
      of 1:
        let m = await ws.receive()
        if m.kind == wmClose: break
        c.messages.add m.data
      of 2:
        let reader = await ws.stream()
        if reader.kind == wmClose: break
        c.messages.add ""
        while true:
          let chunk = await reader.readChunk()
          if chunk.len == 0: break
          c.messages[^1].add chunk
      else:
        c.texts.add "onetwo"
        ws.stream(writer):
          await writer.write("one")
          await ws.ping("p")
          await writer.write("two")
      plan = plan shr 2
  finally: await ws.close()

proc useEvents(s: Session, c: Call, target: string, h: Headers) {.async.} =
  let events = await s.client.sse(target, headers = h, reconnect = (c.how and 1) != 0,
    retryMs = 1, maxRetryMs = 2, minRetryMs = 1,
    idleTimeoutMs = (if s.unread: 0 else: 8), cancel = c.cancel)
  try:
    while c.events.len < mostEvents:
      let ev = await events.next()
      if ev.isNone: break
      c.lastId = ev.get.id.strip               # (a field has no blanks around it)
      c.events.add ev.get.data & ev.get.event
      c.ids.add ev.get.id
  finally: await events.close()

proc run(s: Session, c: Call) {.async.} =
  let api = s.client
  let target = "http://" & home & "/" & $c.n
  var h = initHeaders({"x-call": $c.n})
  if (c.how and 8) != 0:
    h["authorization"] = ownSecret
    h["cookie"] = "own=" & ownSecret
  if (c.how and 16) != 0: h["idempotency-key"] = "k"
  template answer(r: untyped) =
    c.response = r
    c.answered = true
  case c.kind
  of 0, 1: answer await api.request(GET, target, headers = h, cancel = c.cancel)
  of 2: answer await api.request(HEAD, target, headers = h, cancel = c.cancel)
  of 3: answer await api.request(POST, target, headers = h, body = c.buffered, cancel = c.cancel)
  of 4: answer await api.request(POST, target, headers = h, body = c.producer, cancel = c.cancel)
  of 5:                                        # a sink that may stop early
    var got = ""
    let r = await api.request(GET, target, headers = h, cancel = c.cancel,
      sink = proc(data: string): Future[bool] {.async.} =
        got.add data
        return (c.how and 1) == 0)
    c.early = r.bodyTruncated
    doAssert r.body.len == 0 and (not c.early or (c.how and 1) != 0)
    answer r
    c.response.body = got
  of 6: await c.readStream(await api.stream(GET, target, headers = h, cancel = c.cancel))
  of 7: await c.readStream(await api.stream(POST, target, headers = h, body = c.producer,
                                            cancel = c.cancel))
  of 8: await s.useEvents(c, target, h)
  else: await s.useWebSocket(c, target, h)

proc start(s: Session, c: Call) =
  proc tracked() {.async.} =
    try: await s.run(c)
    except CatchableError as e: c.error = e
  c.fut = tracked()

# --- what must hold ---------------------------------------------------------

iterator marks(text: string): string =
  var at = text.find('~')
  while at >= 0:
    if at + 4 < text.len and text[at + 4] == '~' and
       text.substr(at + 1, at + 3).allCharsInSet(Digits):
      yield text.substr(at, at + 4)
      at += 4
    at = text.find('~', at + 1)

proc checkMarks(c: Call, r: Response) =
  ## All that the server has marked in `r` is of the last request of the call.
  if r.headers.get("content-encoding").len > 0: return      # nobody knows what comes out
  var all = r.reason & "\n" & r.body
  for fields in [r.headers, r.trailers]:
    for name, value in fields.pairs: all.add "\n" & name & "\n" & value
  for m in all.marks:
    doAssert m == mark(c.last),
      "call " & $c.n & " ends with request " & $c.last & ", but got " & m

proc checkIds(s: Session, c: Call) =
  ## An event comes from one connection. Its id may be from an earlier one, as an id counts
  ## until the next one, but not from an event that never came to its blank line.
  for k, ev in c.events:
    var source = ""
    for m in ev.marks:
      if source.len == 0: source = m
      doAssert m == source, "an event of two connections: " & ev.escape
    var origin = ""
    for m in c.ids[k].marks:
      if origin.len == 0: origin = m
      doAssert m == origin, "an id of two connections: " & c.ids[k].escape
    if origin.len == 0 or origin == source: continue
    var whole = false
    for l in s.links:
      # (0 is what the server says before there is a request.)
      if origin == mark(0) or l.asked.anyIt(it.call == c.n and mark(it.serial) == origin):
        let at = l.sent.find(origin)
        if at >= 0 and "\n\n" in l.sent.substr(at).multiReplace(("\r\n", "\n"), ("\r", "\n")):
          whole = true
    doAssert whole, "the id of an event that was cut short: " & c.ids[k].escape

proc checkEvents(s: Session, c: Call) =
  ## The events of each connection come in order and without a gap. If the call has gone on
  ## to another connection, it has had them all.
  var got: seq[int]
  for ev in c.events:
    for part in ev.split('#'):                 # (the server says # before a digit only here)
      if part.len in 1 .. 9 and part.allCharsInSet(Digits) and "#" & part & "#" in ev:
        got.add parseInt(part)
  var links: seq[Link]
  for l in s.links:
    if l.asked.len > 0 and l.asked[^1].call == c.n: links.add l
  for k, l in links:
    var mine: seq[int]
    for n in got:
      if n in l.events: mine.add n
    for i, n in mine: doAssert l.events[i] == n, "an event is missing: " & $mine & " of " & $l.events
    if k < links.high and s.patient and l.ended and not l.noisy and
       l.sent.startsWith("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream"):
      doAssert mine.len == l.events.len, "events are lost at a reconnect: " & $mine & " of " & $l.events

proc checkMessages(s: Session, c: Call) =
  ## What the WebSocket has got is what the server has sent, as far as that is known.
  let l = c.lastLink
  if l == nil: return
  for i, data in c.messages:
    if i >= l.messages.len: break
    if i == c.messages.high and c.error != nil: doAssert l.messages[i].startsWith(data)
    else: doAssert l.messages[i] == data, "a message has changed: " & data.escape

proc checkIdle(s: Session, most: int) =
  ## The pool keeps no more connections than it may.
  var open: CountTable[string]
  for l in s.links:
    if l.asked.len > 0 and not l.peer.ended: open.inc l.asked[^1].host
  for host in toSeq(open.keys):
    s.until("too many idle connections to " & host):
      var n = 0
      for l in s.links:
        if l.asked.len > 0 and not l.peer.ended and l.asked[^1].host == host: inc n
      n <= most

proc checkOutcome(s: Session, c: Call) =
  let e = c.error
  if c.kind == 8:
    s.checkIds(c)
    s.checkEvents(c)
  elif c.kind == 9: s.checkMessages(c)
  elif e == nil and not c.early:
    doAssert c.last notin s.cut, "an answer that was cut short is taken for whole"
  if s.cap > 0: doAssert c.response.body.len <= s.cap, "more than maxResponseBytes"
  if e == nil:
    if c.answered: c.checkMarks(c.response)
  elif e of HttpError: c.checkMarks((ref HttpError)(e).response)
  else:
    doAssert e of IOError or e of TimeoutError or e of ResponseTooLargeError or
      e of HeaderTooLargeError or e of ProtocolError or e of UnprocessedError or
      e of WsMessageTooLarge or e of OSError or $e.name in ["ValueError", "UrlError", "WsInvalidUtf8"] or
      e of RequestCancelledError and c.cancel.cancelled or
      e of ProducerError and (c.how and 2) != 0,
      "undocumented " & $e.name & ": " & e.msg
  if c.kind <= 7 and c.last in s.good:
    # A good answer, to a request that came on a connection with nothing else on it.
    let body = s.good[c.last]
    if e == nil:
      doAssert c.response.status == 200
      if c.early: doAssert body.startsWith(c.response.body)
      else: doAssert c.response.body == body, "a good answer of " & $body.len &
        " bytes comes out as " & $c.response.body.len
    else:
      doAssert e of TimeoutError and not s.patient or e of RequestCancelledError or
        e of ResponseTooLargeError and s.cap > 0 and body.len > s.cap,
        "a good answer fails: " & $e.name & ": " & e.msg
  if e != nil and (e of HeaderTooLargeError or e.msg.startsWith("h1: ")) and c.lastLink != nil:
    let l = c.lastLink
    s.until("a connection out of step stays open"):
      if not l.peer.closed: s.hear(l)
      l.peer.ended

proc configure(cur: var Cursor): NaviConfig =
  let a = cur.nextByte
  let b = cur.nextByte
  result = initNaviConfig()
  result.unixSocket = socketPath
  result.retry.limit = a and 1
  result.retry.maxDelay = 1
  result.retry.noReplay = (a and 2) != 0
  result.throwHttpErrors = (a and 4) == 0
  result.decompress = (a and 8) == 0
  if (a and 16) != 0: result.maxResponseBytes = 1500
  if (a and 32) != 0: result.http = {H1}
  if (a and 64) != 0: result.expectContinueMs = 3
  if (a and 128) != 0: result.maxIdleConnsPerHost = 1
  case b and 3
  of 0: discard
  of 1: result.auth = basicAuth("u", configSecret)
  of 2: result.auth = bearerAuth(configSecret)
  else: result.auth = digestAuth("u", configSecret)
  if (b and 4) != 0: result.maxRedirects = (b shr 6) and 1
  # All short, and the server waits for nothing but the client. So they only run out if the
  # script stops, or on a busy machine: nothing here may depend on them.
  if (b and 128) != 0:
    result.timeouts.read = 0
    result.timeouts.attempt = 0
    result.timeouts.total = 0
  else:
    # Without one on a read, or a busy machine would hide that the other two do not work.
    result.timeouts.read = if (b and 24) != 0 and (b and 64) != 0: 0 else: 8
    if (b and 8) != 0: result.timeouts.attempt = 12
    if (b and 16) != 0: result.timeouts.total = 30
  if (b and 32) != 0:
    result.middleware = @[NaviMiddleware(proc(ctx: NaviContext): Future[void] {.async.} =
      await ctx.next())]

fuzzMain:
  var cur = Cursor(data: input)
  prepareLoop()                                # it has descriptors of its own
  let before = openDescriptors()
  let s = Session()
  let config = cur.configure()
  s.cap = config.maxResponseBytes
  s.unread = config.timeouts.read <= 0
  s.timed = config.timeouts.total > 0 or config.timeouts.attempt > 0
  s.patient = s.unread and not s.timed
  s.redirects = config.maxRedirects
  s.attempts = 1 + config.retry.limit
  s.digest = config.auth.kind == akDigest
  s.replays = not config.retry.noReplay
  s.client = newNavi(config)
  let calls = cur.nextByte
  for n in 0 .. (calls and 3):
    let what = cur.nextByte
    let how = cur.nextByte
    var size = cur.nextByte * 64
    if size >= 252 * 64: size = 400_000        # more than the socket takes at once
    s.calls.add Call(n: n, kind: what mod 10, how: how, size: size, cancel: newCancelToken(),
                     stepsLeft: if what >= 200: how shr 3 else: -1)
  s.parts = parseScript(input.substr(cur.pos))
  # One after the other, so that they can use each other's connections, or all at once.
  for c in s.calls:
    # Time for the server to say something, or to hang up, while no request is out.
    if (calls and 4) != 0:
      for _ in 1 .. 6: s.turn()
    s.start(c)
    if calls < 224: s.until("call " & $c.n & " does not end", c.fut.finished)
  for c in s.calls: s.until("call " & $c.n & " does not end", c.fut.finished)
  for c in s.calls: s.checkOutcome(c)
  s.checkIdle(if config.maxIdleConnsPerHost > 0: config.maxIdleConnsPerHost else: 8)
  let closing = s.client.close()
  s.until("the client does not close", closing.finished)
  doAssert not closing.failed
  for l in s.links: l.peer.close()
  s.until("a descriptor stays open", openDescriptors() == before)
