## Sans-io HTTP/1.1: pure serialization and an incremental response parser.
##
## No sockets here. Callers serialize a request to bytes, then feed received
## bytes into `H1Parser` until `finished`. This keeps the wire logic identical
## across the sync, asyncdispatch, and chronos backends and unit-testable in
## isolation.

import std/strutils
import ../core/[headers, url, request, response]

proc sendsExpectContinue*(req: Request): bool =
  ## Whether an `expectContinue` head for this request will actually put
  ## `Expect: 100-continue` on the wire. navi adds the field when the caller set no
  ## `Expect` of their own, and a caller who set that exact expectation keeps theirs
  ## (same field, same meaning, so no duplicate is emitted).
  ##
  ## Any OTHER `Expect` value is a caller extension navi neither sends 100-continue
  ## for nor understands, so the gate must not wait on it: the send path checks this
  ## before arming the wait, otherwise a foreign expectation would stall the upload
  ## for the whole `expectContinueMs` before the body went out.
  var present = false
  for v in req.headers.getAll("expect"):
    present = true
    if cmpIgnoreCase(v.strip(chars = {' ', '\t'}), "100-continue") == 0: return true
  not present

proc withoutFraming(options: string): string =
  ## A `Connection` value less the fields that a proxy must not remove as hop-by-hop,
  ## since the next server would then find other requests in this one.
  for option in options.split(','):
    # (All kinds of blanks: some proxies trim more than the two of HTTP.)
    if option.strip.toLowerAscii in ["content-length", "transfer-encoding", "host"]: continue
    if result.len > 0: result.add ','
    result.add option

proc serializeHead*(req: Request, chunked = false, expectContinue = false,
                    proxyAuth = ""): string =
  ## Request line, headers, and the terminating blank line (no body). Adds Host
  ## when missing, and either Transfer-Encoding: chunked (streaming upload) or
  ## Content-Length. HTTP/1.1 keeps connections alive by default, which pooling
  ## relies on.
  ##
  ## `expectContinue` adds `Expect: 100-continue` (the h1 upload gate, #392). It is a
  ## parameter here rather than a field the caller sets on a copy of the request: a
  ## copy would clone the whole `Request`, buffered body included, to add one field,
  ## which is the very copy #244 removed from this path. Building it into the head
  ## string costs the field and nothing else, and keeps the header off `req`, so h2/h3
  ## (which build their field lists from `req`) can never pick it up.
  ##
  ## `proxyAuth` is the connection's `Proxy-Authorization` value (`absoluteFormAuth`).
  # navi owns transfer framing: a streamed body (`bodyStream`) or trailers select the
  # chunked path (`chunked = true`, which frames the body and adds the header). A caller
  # must not set Transfer-Encoding by hand -- on the buffered path (`chunked = false`)
  # the header loop below would advertise it while the body is written unframed, a
  # connection-desyncing / request-smuggling footgun (#273). Reject rather than emit it.
  if not chunked and req.headers.contains("transfer-encoding"):
    raise newException(ValueError,
      "navi: use a streaming body (bodyStream) for chunked transfer; " &
      "do not set a Transfer-Encoding request header manually")
  if chunked and req.headers.contains("transfer-encoding"):
    # A field the caller did set has to end in `chunked`, once: the body below is framed
    # that way, and under any other coding a peer cannot tell where it ends (RFC 9112
    # 6.1), so it would read the framing as body, or the body as the next request.
    let codings = req.headers.getAll("transfer-encoding").join(",").split(',')
    for i, coding in codings:
      # (Nor an empty one: a peer may look at the first field alone.)
      let name = coding.strip(chars = {' ', '\t'})
      if name.len == 0 or (cmpIgnoreCase(name, "chunked") == 0) != (i == codings.high):
        raise newException(ValueError,
          "navi: a streamed body is sent chunked; the Transfer-Encoding request header '" &
          codings.join(",") & "' does not say so")
  # navi owns the length too (`contentLength`). On the chunked path there is none: both
  # framing headers on one request is the CL.TE smuggling ambiguity (RFC 9112 6.1 tells a
  # recipient to ignore the length, but intermediaries disagree in practice) (#294).
  let target = if req.absoluteForm: req.url.absoluteTarget else: req.url.requestTarget
  result = $req.verb & " " & target & " HTTP/1.1\r\n"
  if not req.headers.contains("host"):
    result.add("Host: " & req.url.authority & "\r\n")
  var callerProxyAuth = false
  for (k, v) in req.headers.pairs:
    if cmpIgnoreCase(k, "content-length") == 0: continue
    if cmpIgnoreCase(k, "proxy-authorization") == 0:
      # Credentials for a proxy. Without absolute form the reader is the origin
      # (direct, or inside a CONNECT or SOCKS5 tunnel), which must not see them (#483).
      if not req.absoluteForm: continue
      callerProxyAuth = true
    if cmpIgnoreCase(k, "connection") == 0:
      let options = v.withoutFraming
      if options.len > 0: result.add(k & ": " & options.strip & "\r\n")
      continue
    result.add(k & ": " & v & "\r\n")
  if req.absoluteForm and proxyAuth.len > 0 and not callerProxyAuth:
    result.add("Proxy-Authorization: " & proxyAuth & "\r\n")
  if chunked:
    if not req.headers.contains("transfer-encoding"):
      result.add("Transfer-Encoding: chunked\r\n")
    # Advertise which fields arrive as trailers (RFC 9110 6.6.2). Recommended so an
    # intermediary keeps them; only added when the caller did not set it themselves.
    # Only the names `finalChunk` will actually emit are listed: a forbidden trailer
    # name is filtered there (#296), so advertising it would promise a field that
    # never arrives.
    if req.trailers.len > 0 and not req.headers.contains("trailer"):
      var names: seq[string]
      for (k, _) in req.trailers.pairs:
        if not isForbiddenTrailer(k): names.add(k)
      if names.len > 0:
        result.add("Trailer: " & names.join(", ") & "\r\n")
  elif req.contentLength >= 0:
    result.add("Content-Length: " & $req.contentLength & "\r\n")
  # The caller's own Expect, if any, was already emitted by the header loop above;
  # adding a second one would send two expectations for one request.
  if expectContinue and not req.headers.contains("expect"):
    result.add("Expect: 100-continue\r\n")
  result.add("\r\n")

proc serializeRequest*(req: Request, proxyAuth = ""): string =
  ## Full request with a buffered body.
  serializeHead(req, proxyAuth = proxyAuth) & req.body

const chunkTerminator* = "0\r\n\r\n"

const h1CoalesceSize* = 16 * 1024
  ## Cap on the streamed-upload write buffer (#299). A producer that yields many tiny
  ## chunks would otherwise cost one socket write -- and, under TLS, one record with
  ## its own header and MAC -- per chunk. The send loop buffers raw body bytes and
  ## flushes what it holds as a single chunk BEFORE an append would take the buffer
  ## past this size, so a framed buffer never exceeds it; a producer chunk already
  ## this large is framed and written on its own. 16 KiB is the maximum TLS record
  ## payload, so a full buffer always fits one record.

const hexDigits = "0123456789ABCDEF"

proc addChunkSize(buf: var string, n: Positive) =
  ## Append `n` as an uppercase hex chunk-size, written digit by digit straight into
  ## `buf`. `fmt"{n:X}"` would allocate a throwaway string per chunk of a streamed
  ## upload, which is the one allocation a chunk header does not need.
  var digits {.noinit.}: array[16, char]        # 16 nibbles spans the whole int range
  var i = 0
  var v = int(n)
  while v > 0:
    digits[i] = hexDigits[v and 0xf]
    inc i
    v = v shr 4
  while i > 0:
    dec i
    buf.add digits[i]

proc addChunk*(buf: var string, data: string) =
  ## Append one HTTP/1.1 chunked-transfer frame for `data` to `buf`. Lets the send
  ## loop pack the last chunk and the terminator into a single write without an
  ## intermediate per-chunk string. An empty `data` appends nothing: an empty chunk
  ## would encode as "0\r\n\r\n", a premature body terminator (#274).
  if data.len == 0: return
  buf.addChunkSize(data.len)
  buf.add "\r\n"
  buf.add data
  buf.add "\r\n"

proc encodeChunk*(data: string): string =
  ## One HTTP/1.1 chunked-transfer frame: `<hex-size>\r\n<data>\r\n`. `data` must be
  ## non-empty. Built into a single preallocated buffer (the payload is copied once,
  ## the size written in place) rather than chained `&` temporaries, since this runs
  ## per chunk of a streamed upload.
  if data.len == 0: return ""
  result = newStringOfCap(data.len + 20)
  result.addChunk(data)

proc finalChunk*(trailers: Headers): string =
  ## The terminating zero-length chunk plus the request trailer fields (RFC 9110
  ## 7.1.2). With no trailers this is exactly `chunkTerminator` ("0\r\n\r\n").
  ##
  ## Fields that must not appear in a trailer section (framing and routing fields,
  ## pseudo-headers, `Trailer` itself) are dropped through the shared
  ## `isForbiddenTrailer`, the same filter h2 and h3 apply. Without it a
  ## `Content-Length` or `Transfer-Encoding` smuggled in as a trailer would be written
  ## straight after the zero chunk, where a lenient intermediary may act on it (#296).
  result = "0\r\n"
  for (k, v) in trailers.pairs:
    if isForbiddenTrailer(k): continue
    result.add(k & ": " & v & "\r\n")
  result.add("\r\n")

proc finalChunk*(req: Request): string = finalChunk(req.trailers)

type
  H1BodyMode = enum
    bmUntilClose, bmLength, bmChunked

  H1State = enum
    stStatusLine, stHeaders, stBody, stChunkSize, stChunkData, stTrailers, stDone

  H1Parser* = object
    state: H1State
    buf: string
    pos: int                ## read cursor into `buf`: bytes consumed but not yet
                            ## dropped. Consuming advances `pos`; `feed` reclaims the
                            ## consumed prefix periodically (see `compact`), like h2's
                            ## FrameDecoder, avoiding the O(lines x bodyBytes) memmove
                            ## a front `delete` per consumed span costs.
    scanned: int            ## how far into `buf` `takeLine` has already looked for a
                            ## CRLF. A line that arrives over many reads is scanned
                            ## once end to end instead of re-scanned from `pos` per
                            ## feed, which is what made a long header quadratic (#406).
                            ## Kept in the same coordinates as `pos`, so `compact`
                            ## shifts it too.
    lineBytes: int          ## bytes of the current line-oriented section already
                            ## consumed (status line + header fields, one chunk-size
                            ## line, or the trailer section). Bounded by
                            ## `maxHeaderListBytes`; reset when the section ends.
    heldLine: string        ## the last header or trailer line: see `addFieldLine`
    bodyMode: H1BodyMode
    remaining: int          ## bytes left in current length-delimited span
    status: int
    reason: string
    version: string
    headers: Headers
    trailers: Headers       ## trailing fields after a chunked body (RFC 9110 7.1.2)
    body: string
    streaming: bool         ## when set, body bytes accumulate in `pending` for
                            ## the engine to drain and hand to a sink, not `body`
    maxBody: int            ## most bytes `body` may take, 0 for no limit: see `limitBody`
    maxDecoded: int         ## the `maxResponseBytes` that this comes from
    pending: string         ## streaming body received since the last `takeBody`
    headRequest: bool       ## response is to a HEAD request -> never has a body
    sawInterim: bool        ## a 1xx interim response (100 Continue / 103 Early Hints)
                            ## has arrived, so the peer demonstrably began responding even
                            ## before the final headers -- mirrors h2's `responseBegan`,
                            ## so a later drop is a truncation, not a keep-alive race
    continued: bool         ## one of them was a 100 Continue
    lengthInDoubt: bool     ## there is a Content-Length next to a Transfer-Encoding that
                            ## names no coding. Another recipient may take the response to
                            ## run until the close, so nothing may follow it
    bodySkipped: bool       ## the request body was never put on the wire: an
                            ## `Expect: 100-continue` upload the server answered with a
                            ## final status instead of a 100. The peer may still be
                            ## waiting for that body, so the connection must not be
                            ## pooled (`keepAliveAfter`) even though the response itself
                            ## is complete and self-delimited
    closing: bool           ## the request said `Connection: close`; not every server
                            ## complies, but the connection is not to be reused

proc asksToClose*(headers: Headers): bool =
  ## Whether a message's `Connection` field says `close`. RFC 9110 5.3: the field may be
  ## split across several lines, so every value counts.
  for v in headers.getAll("connection"):
    if "close" in v.toLowerAscii: return true

proc initH1Parser*(streaming = false, headRequest = false, closing = false): H1Parser =
  ## `headRequest` and `closing` (see `asksToClose`) describe the request that the
  ## response answers.
  result.state = stStatusLine
  result.bodyMode = bmUntilClose
  result.streaming = streaming
  result.headRequest = headRequest
  result.closing = closing

proc addRange(dst: var string, src: string, first, n: int) {.inline.} =
  ## Append `src[first ..< first + n]` to `dst` without materializing the slice as
  ## its own string first. Body bytes are copied out of the parse buffer once per
  ## read on the hot path, so the slice temporary is pure overhead.
  if n <= 0: return
  let start = dst.len
  dst.setLen(start + n)
  copyMem(addr dst[start], unsafeAddr src[first], n)

proc emitBody(p: var H1Parser, first, n: int) =
  ## Hand `buf[first ..< first + n]` to the body sink for this parser's mode.
  if p.streaming:
    p.pending.addRange(p.buf, first, n)
  else:
    enforceMaxResponse(p.body.len + n, p.maxBody, p.maxDecoded)
    p.body.addRange(p.buf, first, n)

proc setStreaming*(p: var H1Parser, streaming: bool) =
  ## Flip the streaming flag after the headers are in (the gated-drain path decides
  ## whether to stream only once status/headers are known). Turning streaming OFF
  ## migrates any body bytes that arrived alongside the headers from `pending` (where
  ## the streaming `emitBody` routed them) into `body`, so the buffered drain below
  ## and `toResponse` see them; from here `emitBody` appends to `body`. Turning it ON
  ## does the reverse move so a later `takeBody` delivers them.
  if p.streaming == streaming: return
  if streaming:
    p.pending.add(move(p.body))
  else:
    p.body.add(move(p.pending))
  p.streaming = streaming

proc takeBody*(p: var H1Parser): string =
  ## Move the streaming body received so far out of the parser, leaving it empty.
  ## The engine drains this per feed, decodes it, and hands it to the sink, so raw
  ## body bytes never accumulate whole in the parser.
  result = move(p.pending)

proc contentEncoding*(p: H1Parser): string =
  ## The response's Content-Encoding (once headers are parsed); "" if absent. The
  ## engine uses it to build a streaming decoder for the body it drains.
  p.headers.contentEncoding

proc finished*(p: H1Parser): bool {.inline.} = p.state == stDone

proc untilCloseBody*(p: H1Parser): bool {.inline.} =
  ## Whether the response body is delimited only by the connection close (no
  ## Content-Length, no chunked framing). Such a body has no end marker of its own,
  ## so the engine has to decide whether the close that ended it was trustworthy.
  p.bodyMode == bmUntilClose

proc limitBody*(p: var H1Parser, maxBody: int) =
  ## Raise `ResponseTooLargeError` as soon as a buffered body takes more than `maxBody`
  ## bytes (0: no limit), and now if its Content-Length says that it will. A server need
  ## not end the body, so its size cannot be left to be checked at the end. For after the
  ## headers. The limit is for the decoded body, which is checked once there is one: an
  ## encoded body may take a bit more (`wireCap`).
  p.maxDecoded = maxBody
  p.maxBody = if maxBody <= 0 or p.contentEncoding.len == 0: maxBody else: wireCap(maxBody)
  let expected = if p.state == stBody and p.bodyMode == bmLength: p.remaining else: 0
  enforceMaxResponse(p.body.len + expected, p.maxBody, p.maxDecoded)

proc headersReady*(p: H1Parser): bool {.inline.} =
  ## True once the status line and all headers are parsed (the body may still be
  ## pending). Lets a streaming caller inspect status/headers, via `toResponse`,
  ## before it starts draining the body.
  p.state notin {stStatusLine, stHeaders}

proc answered*(p: H1Parser): bool {.inline.} =
  ## Whether a response head has arrived in full: a 1xx interim (which the parser
  ## discards) or the final one.
  p.sawInterim or p.headersReady

proc continued*(p: H1Parser): bool {.inline.} = p.continued
  ## Whether the server has sent a `100 Continue`. Another interim response, a 103 for one,
  ## says nothing about the request body (RFC 9110 15.2).

proc status*(p: H1Parser): int {.inline.} = p.status
  ## Of the final response, once `headersReady`.

proc responseBegan*(p: H1Parser): bool {.inline.} =
  ## True once the peer has sent ANY byte of a response. Used to classify a connection
  ## drop, like the h2 `responseBegan`: after that it is a truncation and no safe
  ## keep-alive race, as the server has the request.
  p.answered or p.state == stHeaders or p.pos < p.buf.len

proc markBodySkipped*(p: var H1Parser) =
  ## Record that the request body was withheld (an expect-gated upload the server
  ## answered before we sent it). Consulted by `keepAliveAfter`: a server that
  ## neither closed nor discarded the expectation would read the next request on this
  ## connection as the missing body, so the connection is retired instead of pooled.
  p.bodySkipped = true

proc lineSectionCap(p: H1Parser, extra: int) =
  ## Bound the line-oriented section being accumulated (status line + header fields,
  ## a chunk-size line, or the trailer section). Without it a peer that opens a line
  ## and then streams bytes forever without a CRLF grows `buf` until the process runs
  ## out of memory: `maxResponseBytes` caps only body bytes (#406).
  if p.lineBytes + extra > maxHeaderListBytes:
    raise newException(HeaderTooLargeError,
      "navi: h1 header section exceeds maxHeaderListBytes (" &
      $maxHeaderListBytes & " bytes)")

const notHttp1Err = "h1: the server's answer is not HTTP/1"

proc mayBeHttp1(buf: string, first: int): bool =
  ## Whether a status line can begin at `first`, as far as the bytes are there. Another
  ## protocol may never send the line end that would show it.
  const prefix = "HTTP/1."
  for i in 0 ..< min(prefix.len, buf.len - first):
    if buf[first + i] != prefix[i]: return false
  true

proc hasBareLf(buf: string, first, stop: int): bool =
  ## Whether a line in `buf[first ..< stop]` ends without a CR. Such a head may never get
  ## the CRLF that the caller waits for.
  for i in first ..< stop:
    if buf[i] == '\n' and (i == 0 or buf[i - 1] != '\r'): return true

proc takeLine(p: var H1Parser, line: var string): bool =
  ## Pop one CRLF-terminated line from the buffer, if a full line is present.
  ## Consuming only advances `pos` (no memmove).
  ##
  ## The CRLF search resumes from `scanned` rather than restarting at `pos`, so a line
  ## delivered over many reads costs one pass in total instead of one pass per read.
  ## It backs up a single byte (`scanned - 1`) because the terminator may straddle a
  ## feed boundary, with the "\r" the last byte of one read and the "\n" the first of
  ## the next; `pos` is the floor, since bytes before it are already consumed.
  let start = max(p.pos, p.scanned - 1)
  let idx = p.buf.find("\r\n", start = start)
  if idx < 0:
    if p.buf.hasBareLf(start, p.buf.len):
      raise newException(ValueError, "h1: line ended by a bare LF")
    p.scanned = p.buf.len            # everything present has now been looked at
    p.lineSectionCap(p.buf.len - p.pos)
    return false
  line = p.buf[p.pos ..< idx]
  p.pos = idx + 2
  p.scanned = p.pos                  # nothing past the consumed line is scanned yet
  p.lineSectionCap(line.len + 2)     # also catches one huge line inside a single feed
  p.lineBytes += line.len + 2
  # A bare CR, LF or NUL in a field would start a new one wherever it is passed on as text
  # (RFC 9110 5.5).
  if hasCtlChars(line):
    raise newException(ValueError, "h1: control character in a header or chunk line")
  true

proc scanHeadEnd*(buf: string, scanned: var int): int =
  ## Index of the blank line (CRLFCRLF) that ends an HTTP/1 head in `buf`, or -1 while
  ## the head is still incomplete. `scanned` carries the search position across calls:
  ## seed it with 0 and pass the same variable back, so a head arriving over many reads
  ## is scanned once rather than re-scanned whole per read. The resume point backs up
  ## three bytes, the most of the four-byte terminator that a previous read can hold.
  ##
  ## Raises `HeaderTooLargeError` once an unterminated head passes `maxHeaderListBytes`,
  ## and an `IOError` for a line that ends in a bare LF.
  ## See `finalHeadEnd`.
  let start = max(0, scanned - 3)
  result = buf.find("\r\n\r\n", start = start)
  # What follows the head is not text: the first WebSocket frames may come with it.
  if buf.hasBareLf(scanned, if result < 0: buf.len else: result):
    raise newException(IOError, "h1: line ended by a bare LF")
  scanned = buf.len
  if result < 0 and buf.len > maxHeaderListBytes:
    raise newException(HeaderTooLargeError,
      "navi: h1 head exceeds maxHeaderListBytes (" & $maxHeaderListBytes &
      " bytes) with no terminating blank line")

proc finalHeadEnd*(buf: string, start, scanned: var int): int =
  ## `scanHeadEnd` for the first head that is not an interim one (1xx, but for the 101
  ## that a handshake asks for), which begins at `start`: seed that with 0 too. The
  ## interim heads stay in `buf`, so all of them together are held to the limit.
  ##
  ## Shared by the sync and async WebSocket handshake readers, which read the `101`
  ## response head by hand rather than through `H1Parser` (#406).
  while true:
    if not buf.mayBeHttp1(start):
      raise newException(IOError, notHttp1Err)
    result = scanHeadEnd(buf, scanned)
    if result < 0 or not buf.continuesWith("HTTP/1.", start) or
       not buf.continuesWith(" 1", start + 8) or buf.continuesWith(" 101", start + 8): return
    start = result + 4
    scanned = start + 3                    # (where `scanHeadEnd` begins, plus three)

proc finishHeaders(p: var H1Parser) =
  p.lineBytes = 0          # the header section ended; an interim restarts the count
  if p.status in 100 .. 199:
    # Interim response (100 Continue, 103 Early Hints, ...): it has no body, and
    # its status/headers are not the final response (RFC 9110 15.2). Drop them and
    # read the final response that follows on the same connection. Record that the peer
    # began responding (`responseBegan`): a subsequent close before the FINAL headers is
    # then a truncation, not a keep-alive race -- the peer demonstrably started replying.
    p.sawInterim = true
    if p.status == 100: p.continued = true
    p.status = 0
    p.reason = ""
    p.headers = initHeaders()
    p.state = stStatusLine
    return
  if p.headRequest or p.status == 204 or p.status == 304:
    # No message body regardless of Content-Length / Transfer-Encoding: a
    # response to HEAD (RFC 9110 9.3.2), or a 204/304 (RFC 9110 15.3.5/15.4.5).
    # Without this the parser would block waiting for a body the server, being
    # correct, never sends -- which for HEAD on a keep-alive connection hangs.
    p.bodyMode = bmLength     # self-delimited (zero length): stays keep-alive reusable
    p.state = stDone
    return
  let hasCl = p.headers.contains("content-length")
  let hasTe = p.headers.contains("transfer-encoding")
  # All fields of the name make one list (RFC 9110 5.3). `identity` is from RFC 2616 and
  # stands for no coding, but behind `chunked` it makes that not the last one.
  var codings: seq[string]
  for v in p.headers.getAll("transfer-encoding"):
    for coding in v.split(','):
      let name = coding.strip(chars = {' ', '\t'}).toLowerAscii    # not VT or FF
      if name.len > 0 and (name != "identity" or codings.len > 0): codings.add name
  if codings.len > 0:
    # navi sends no TE, so chunked, once, is all a server may use (RFC 9112 6.1, 7.4). A
    # body under any other coding is not the one that the headers describe.
    if codings != ["chunked"]:
      raise newException(ValueError,
        "h1: unsupported Transfer-Encoding: " & codings.join(", "))
    # RFC 9112 6.1/6.3: chunked framing together with a Content-Length is the classic
    # request-smuggling ambiguity. Reject rather than silently prefer one and pool a
    # possibly-poisoned connection.
    if hasCl:
      raise newException(ValueError, "h1: both Transfer-Encoding: chunked and Content-Length")
    p.bodyMode = bmChunked
    p.state = stChunkSize
  elif hasCl:
    # RFC 9112 6.3: multiple Content-Length values must agree (a conflict is a framing
    # error / smuggling vector); collapse duplicates, reject a conflict.
    let lengths = p.headers.getAll("content-length")
    let clVal = lengths[0]
    for v in lengths:
      if v != clVal:
        raise newException(ValueError, "h1: conflicting Content-Length values")
    # RFC 9112 6.3: Content-Length is 1*DIGIT. parseInt would accept a leading '+' (a
    # smuggling differential) and the old negative guard only caught '-'. Require pure
    # digits; parseInt still raises (caught upstream) on an overflowing value.
    if clVal.len == 0 or not clVal.allCharsInSet({'0' .. '9'}):
      raise newException(ValueError, "h1: invalid Content-Length")
    p.remaining = parseInt(clVal)
    p.bodyMode = bmLength
    # The length ought not to count next to a Transfer-Encoding, whatever that says (RFC
    # 9112 6.3). Some old servers send `identity` with a length all the same, so it is read,
    # but it does not decide where the next response begins.
    p.lengthInDoubt = hasTe
    p.state = if p.remaining == 0: stDone else: stBody
  else:
    p.bodyMode = bmUntilClose
    p.state = stBody

proc parseChunkSize(line: string): int =
  ## The size in a chunk-size line, without its extensions (RFC 9112 7.1): hex digits and
  ## nothing else, unlike `parseHexInt`, which takes `0x5`, `#5` and `0_5` as well and
  ## wraps around. A size that another recipient reads differently desynchronises the
  ## connection. Some servers pad the digits with blanks on the right.
  const maxChunkSize = min(1'i64 shl 40, high(int).int64 - 2)
    ## Far above any real chunk; `remaining + 2` must not overflow (#274).
  let semi = line.find(';')
  let hex = (if semi < 0: line else: line[0 ..< semi]).strip(leading = false,
                                                             chars = {' ', '\t'})
  var size = 0'i64
  for c in hex:
    let digit = case c
      of '0' .. '9': ord(c) - ord('0')
      of 'a' .. 'f': ord(c) - ord('a') + 10
      of 'A' .. 'F': ord(c) - ord('A') + 10
      else: raise newException(ValueError, "h1: invalid chunk size")
    size = size shl 4 or digit
    if size > maxChunkSize: raise newException(ValueError, "h1: invalid chunk size")
  if hex.len == 0: raise newException(ValueError, "h1: invalid chunk size")
  size.int

proc step(p: var H1Parser): bool =
  ## Advance one unit of work; returns false when it needs more bytes.
  case p.state
  of stStatusLine:
    if not p.buf.mayBeHttp1(p.pos):
      raise newException(ValueError, notHttp1Err)
    var line: string
    if not p.takeLine(line): return false
    (p.version, p.status, p.reason) = parseStatusLine(line)
    p.state = stHeaders
    true
  of stHeaders:
    var line: string
    if not p.takeLine(line): return false
    p.headers.addFieldLine(p.heldLine, line)
    if line.len == 0: p.finishHeaders()
    true
  of stBody:
    let avail = p.buf.len - p.pos
    case p.bodyMode
    of bmLength:
      let take = min(p.remaining, avail)
      if take == 0: return false
      p.emitBody(p.pos, take)
      p.pos += take
      dec p.remaining, take
      if p.remaining == 0: p.state = stDone
      true
    of bmUntilClose:
      if avail == 0: return false
      p.emitBody(p.pos, avail)
      p.pos = p.buf.len
      false # need EOF to terminate; drained for now
    else: false
  of stChunkSize:
    var line: string
    if not p.takeLine(line): return false
    p.remaining = parseChunkSize(line)
    p.lineBytes = 0   # each chunk-size line is capped on its own, and the trailer
                      # section that a zero-size chunk opens starts a fresh count
    p.state = if p.remaining == 0: stTrailers else: stChunkData
    true
  of stChunkData:
    # Emit what of the chunk has arrived instead of waiting for all of it: a server
    # is free to declare one multi-megabyte chunk, and buffering it whole would hold
    # that chunk in the parser even on the streaming path, where the size cap
    # (applied to emitted bytes) could then never fire to stop it. Chunk boundaries
    # are framing, not delivery units (RFC 9112 7.1).
    #
    # Incremental delivery stops one byte short, though: the LAST byte of a chunk is
    # held back until its terminating CRLF has been verified, so no chunk is ever
    # fully delivered on the strength of a size line alone. A desynced or smuggled
    # chunk therefore cannot land complete in a sink before the error is raised, and
    # what a streaming consumer did receive is always a strict prefix of the chunk,
    # exactly as a body cut short by a dropped connection is.
    let avail = p.buf.len - p.pos
    if avail >= p.remaining + 2:
      # The rest of the chunk and its terminator are both here. RFC 9112 7.1:
      # chunk-data is terminated by CRLF. Verify it instead of blindly consuming two
      # bytes -- a missing CRLF is a framing desync that would otherwise deliver a
      # corrupted body and could leave the pooled connection poisoned. Raising here
      # leaves the parser short of stDone, so `keepAliveAfter` refuses the connection.
      if p.buf[p.pos + p.remaining] != '\r' or p.buf[p.pos + p.remaining + 1] != '\n':
        raise newException(ValueError, "h1: chunk data not terminated by CRLF")
      p.emitBody(p.pos, p.remaining)
      p.pos += p.remaining + 2
      p.remaining = 0
      p.state = stChunkSize
      true
    else:
      # Still mid-chunk: deliver everything except the final byte. `remaining` never
      # reaches 0 on this path, so the terminator check above is the only way out of
      # a chunk. A 1-byte chunk delivers nothing here, by the same rule.
      let take = min(avail, p.remaining - 1)
      if take <= 0: return false
      p.emitBody(p.pos, take)
      p.pos += take
      dec p.remaining, take
      true
  of stTrailers:
    var line: string
    if not p.takeLine(line): return false
    p.trailers.addFieldLine(p.heldLine, line)
    if line.len == 0: p.state = stDone
    true
  of stDone:
    false

const h1CompactMin = 8 * 1024
  ## Smallest consumed prefix worth shifting the retained bytes for (see `compact`).

proc compact(p: var H1Parser) =
  ## Reclaim the consumed prefix of the parse buffer. Fully consumed is the common
  ## case (a read that ends on a frame boundary) and costs nothing but a `setLen`.
  ## Otherwise the retained bytes are moved down IN PLACE, and only once the prefix
  ## is both worth reclaiming and at least as large as what the move copies -- so
  ## shifting stays amortized O(1) per byte rather than re-copying a large retained
  ## remainder on every feed to drop a few consumed header bytes.
  if p.pos == 0: return
  if p.pos >= p.buf.len:
    p.buf.setLen(0)
  elif p.pos >= h1CompactMin and p.pos >= p.buf.len - p.pos:
    let keep = p.buf.len - p.pos
    moveMem(addr p.buf[0], addr p.buf[p.pos], keep)
    p.buf.setLen(keep)
  else:
    return                               # leave the prefix; the cursor skips it
  # `scanned` indexes the same buffer, so it shifts with it. It can sit behind `pos`
  # (body consumption advances `pos` without scanning), hence the clamp at 0.
  p.scanned = max(0, p.scanned - p.pos)
  p.pos = 0

proc feed*(p: var H1Parser, data: openArray[char]) =
  ## Supply received bytes and drive the state machine as far as it can go.
  p.compact()
  if data.len > 0:
    let start = p.buf.len
    p.buf.setLen(start + data.len)
    copyMem(addr p.buf[start], unsafeAddr data[0], data.len)
  while p.step(): discard

proc eof*(p: var H1Parser) =
  ## Signal connection close. Completes a body that runs until close.
  if p.state == stBody and p.bodyMode == bmUntilClose:
    p.state = stDone

proc mayBeReused*(p: H1Parser): bool =
  ## Whether the connection can be reused if the response ends as its headers say.
  if p.bodyMode == bmUntilClose or p.lengthInDoubt: return false
  # An expect-gated request whose body we never sent: see `markBodySkipped`.
  if p.bodySkipped or p.closing: return false
  # Only pool an HTTP/1.1 peer. HTTP/1.0 keep-alive (via `Connection: keep-alive`) is
  # spec-permitted (RFC 9112 6.3) but notoriously ambiguous through proxies, so we
  # deliberately decline to reuse a 1.0 connection rather than risk a desync (#274).
  if p.version != "HTTP/1.1": return false
  not p.headers.asksToClose()

proc worthDraining*(p: H1Parser, most: int): bool =
  ## Whether the connection can be reused once the rest of the body was read, and that is,
  ## as far as one can tell, no more than `most` bytes.
  p.mayBeReused() and (p.bodyMode != bmLength or p.remaining <= most)

proc keepAliveAfter*(p: H1Parser): bool =
  ## Whether the connection can be reused once this response is fully read.
  ## Requires the response to be fully consumed (`stDone`) -- reusing a connection
  ## whose body was not completely read leaves those bytes on the wire, so the next
  ## request on it parses stale body as its status line (a short read on a pooled
  ## keep-alive connection is exactly this case). Also requires a self-delimited body
  ## (one that ends only at connection close cannot be pooled), that neither side asked
  ## to close, and an HTTP/1.1 peer.
  if p.state != stDone: return false
  if p.pos < p.buf.len: return false   # more than the response: nobody asked for it
  p.mayBeReused()

proc trailers*(p: H1Parser): Headers =
  ## Trailing header fields received after a chunked body (empty if none).
  p.trailers

proc toResponse*(p: H1Parser): Response =
  # Trailers are surfaced separately (`result.trailers`), never merged into the header
  # set: RFC 9110 6.5.1 forbids blindly merging trailing fields, and keeping them apart
  # is what makes the parser's lack of trailer-name filtering safe -- a trailer cannot
  # override a real header (e.g. a smuggled Content-Length in a trailer is inert) (#274).
  result = initResponse(p.status, p.reason, p.version, p.headers, p.body)
  result.trailers = p.trailers

proc takeResponse*(p: var H1Parser): Response =
  ## `toResponse` of a response that has ended, with the body moved out of the parser.
  let body = move p.body
  result = p.toResponse()
  result.body = body
