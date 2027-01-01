## Sans-io HTTP/1.1 unit tests: serialization and the incremental parser.
## No sockets — bytes in, response out.

import unittest
import std/[strutils, strformat]
import navi/core/[headers, url, request, response]
import navi/proto/h1

suite "h1 serialize":
  test "the request serializer should add Host and keep the connection alive by default":
    var req = Request(verb: GET, url: parseUrl("http://example.com/path?q=1"))
    let wire = serializeRequest(req)
    check wire.startsWith("GET /path?q=1 HTTP/1.1\r\n")
    check "Host: example.com\r\n" in wire
    check "Connection: close" notin wire

  test "the request serializer should set Content-Length when a body is present":
    var req = Request(verb: POST, url: parseUrl("http://h/"), body: "hello")
    let wire = serializeRequest(req)
    check "Content-Length: 5\r\n" in wire
    check wire.endsWith("\r\n\r\nhello")

  test "the request serializer should include the port in Host when it is non-default":
    var req = Request(verb: GET, url: parseUrl("http://h:8080/"))
    check "Host: h:8080\r\n" in serializeRequest(req)

  test "a caller-supplied Content-Length should be dropped on the chunked path (#294)":
    # Emitting it next to Transfer-Encoding: chunked is the CL.TE smuggling ambiguity,
    # and the length is wrong anyway (the real body is the producer's). navi strips it,
    # matching h2 and h3.
    var req = Request(verb: POST, url: parseUrl("http://h/"))
    req.headers = initHeaders()
    req.headers["Content-Length"] = "5"
    req.bodyStream = proc(): string = ""
    let head = serializeHead(req, chunked = true)
    check "Transfer-Encoding: chunked\r\n" in head
    check "content-length" notin head.toLowerAscii

  test "a streamed body should be refused unless Transfer-Encoding ends in chunked (#685)":
    # An empty one went out as it was: the server then took the chunks for the next request.
    for (value, good) in {"": false, " ": false, "gzip": false, "chunked, gzip": false,
                          "chunked,": false, ",chunked": false, "chunked": true, "gzip, Chunked": true}:
      var req = Request(verb: POST, url: parseUrl("http://h/"))
      req.headers = initHeaders({"Transfer-Encoding": value})
      if good: check serializeHead(req, chunked = true).count("Transfer-Encoding") == 1
      else:
        expect ValueError: discard serializeHead(req, chunked = true)

  test "expectContinue should add the field without copying the request (#392)":
    # The gate asks the serializer for the field instead of setting it on a clone of
    # the Request (which would clone a buffered body too, the copy #244 removed).
    var req = Request(verb: POST, url: parseUrl("http://h/"), body: "hello")
    req.headers = initHeaders()
    let head = serializeHead(req, chunked = false, expectContinue = true)
    check head.count("Expect: 100-continue\r\n") == 1
    check "Content-Length: 5\r\n" in head              # the rest of the head is unchanged
    check head.endsWith("\r\n\r\n")                   # and it is still only a head
    check "expect" notin serializeHead(req).toLowerAscii  # off by default

  test "a caller-supplied Expect should never be duplicated or overridden (#392)":
    var own = Request(verb: POST, url: parseUrl("http://h/"), body: "hello")
    own.headers = initHeaders()
    own.headers["Expect"] = "100-continue"
    # The header loop already emitted the caller's field; navi must not add a second.
    check serializeHead(own, chunked = false, expectContinue = true)
            .count("100-continue") == 1
    check own.sendsExpectContinue()        # it is the expectation navi waits for

    var foreign = Request(verb: POST, url: parseUrl("http://h/"), body: "hello")
    foreign.headers = initHeaders()
    foreign.headers["Expect"] = "something-else"
    let fhead = serializeHead(foreign, chunked = false, expectContinue = true)
    check "Expect: something-else\r\n" in fhead
    check "100-continue" notin fhead       # the caller's expectation stands alone
    check not foreign.sendsExpectContinue()  # so the gate must not wait on it

  test "sendsExpectContinue should be true for a request with no Expect of its own":
    var bare = Request(verb: POST, url: parseUrl("http://h/"), body: "hi")
    bare.headers = initHeaders()
    check bare.sendsExpectContinue()
    bare.headers["expect"] = "  100-CONTINUE  "   # case and padding insensitive
    check bare.sendsExpectContinue()

  test "a caller's Content-Length should never differ from the body (#517)":
    # Any other value makes the server read the body as a request, or a request as body.
    for (verb, body, value, sent) in [
        (POST, "hello", "5", 5), (POST, "hello", "3", 5), (POST, "hello", "30", 5),
        (GET, "hello", "3", 5), (POST, "", "30", 0), (GET, "", "0", 0), (HEAD, "", "0", 0),
        (GET, "", "30", -1), (HEAD, "", "30", -1), (DELETE, "", "x", -1)]:
      checkpoint $verb & " " & body & " " & value
      var req = Request(verb: verb, url: parseUrl("http://h/"), body: body)
      req.headers.add("Content-Length", value)
      req.headers.add("content-length", value)
      let head = serializeHead(req).toLowerAscii
      check head.count("content-length") == ord(sent >= 0)
      if sent >= 0: check "\r\ncontent-length: " & $sent & "\r\n" in head

  test "the request serializer should not let Connection name the framing fields":
    # A proxy removes what it names, and the body would be the next request.
    for (value, sent) in {"Content-Length": "", "transfer-encoding ,\tHOST": "",
                          "content-length\f,\vhost": "",
                          "close": "close", "X-A, content-length, X-B": "X-A, X-B",
                          "Content-Length, keep-alive": "keep-alive"}:
      checkpoint value
      var req = Request(verb: POST, url: parseUrl("http://h/"), body: "hello")
      req.headers.add("Connection", value)
      let head = serializeHead(req)
      check head.count("Connection") == ord(sent.len > 0)
      if sent.len > 0: check "\r\nConnection: " & sent & "\r\n" in head
      check "\r\nContent-Length: 5\r\n" in head

  test "the request serializer should reject a manually-set Transfer-Encoding on a buffered body (#273)":
    var req = Request(verb: POST, url: parseUrl("http://h/"), body: "hello")
    req.headers = initHeaders()
    req.headers["transfer-encoding"] = "chunked"
    expect ValueError: discard serializeRequest(req)

  test "the request serializer should send Content-Length: 0 for an empty POST (#274)":
    var req = Request(verb: POST, url: parseUrl("http://h/"))
    check "Content-Length: 0\r\n" in serializeRequest(req)

  test "the request serializer should not add Content-Length: 0 to an empty GET (#274)":
    var req = Request(verb: GET, url: parseUrl("http://h/"))
    check "Content-Length" notin serializeRequest(req)

  test "encodeChunk should return empty for empty data rather than a premature terminator (#274)":
    check encodeChunk("") == ""
    check encodeChunk("ab") == "2\r\nab\r\n"

  test "encodeChunk should write the chunk size as uppercase hex at every width (#244)":
    # The size is written digit by digit into the output buffer rather than through a
    # formatted temporary, so check the boundaries a hand-rolled hex writer can get
    # wrong: single digit, nibble rollover, and a multi-byte size.
    for n in [1, 9, 10, 15, 16, 17, 255, 256, 4095, 4096, 1048576]:
      let data = repeat('x', n)
      check encodeChunk(data) == fmt"{n:X}" & "\r\n" & data & "\r\n"

  test "addChunk should append frames to an existing buffer and skip empty data (#244)":
    var buf = "head:"
    buf.addChunk("")                  # an empty chunk would be a premature terminator
    buf.addChunk("abc")
    buf.addChunk(repeat('y', 26))
    check buf == "head:3\r\nabc\r\n1A\r\n" & repeat('y', 26) & "\r\n"

  test "validateRequest should reject a header or trailer name that is not a token (#525)":
    for name in ["", "Q ", "Q:Q", ":path", "a/b", "\xe9"]:
      checkpoint name
      var req = Request(verb: GET, url: parseUrl("http://h/"))
      req.headers.add(name, "a")
      expect ValueError: validateRequest(req)
      req.headers = initHeaders()
      req.trailers.add(name, "a")
      expect ValueError: validateRequest(req)

  test "validateRequest should reject CR/LF in the request path (#274)":
    var req = Request(verb: GET, url: parseUrl("http://h/a"))
    req.url = parseUrl("http://h/a")
    req.url.raw.path = "/a\r\nX-Injected: 1"
    expect ValueError: validateRequest(req)

  test "the request serializer should bracket an IPv6 host literal in the Host header (#270)":
    var req = Request(verb: GET, url: parseUrl("http://[2001:db8::1]:8080/x"))
    check "Host: [2001:db8::1]:8080\r\n" in serializeRequest(req)
    var reqDef = Request(verb: GET, url: parseUrl("http://[2001:db8::1]/x"))
    check "Host: [2001:db8::1]\r\n" in serializeRequest(reqDef)   # default port, still bracketed

proc parseAll(chunks: varargs[string]): Response =
  var p = initH1Parser()
  for c in chunks:
    p.feed(c)
  if not p.finished: p.eof()
  check p.finished
  p.toResponse()

proc parseKA(chunks: varargs[string]): bool =
  ## Parse to completion and report whether the connection may be pooled.
  var p = initH1Parser()
  for c in chunks:
    p.feed(c)
  if not p.finished: p.eof()
  p.keepAliveAfter()

suite "h1 parse":
  test "the h1 parser should read a Content-Length body":
    let r = parseAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    check r.status == 200
    check r.reason == "OK"
    check r.httpVersion == "HTTP/1.1"
    check r.body == "hello"
    check r.headers.get("content-length") == "5"

  test "the h1 parser should reassemble a response split across feeds":
    let r = parseAll("HTTP/1.1 20", "0 OK\r\nContent-Len", "gth: 3\r\n\r\nab", "c")
    check r.status == 200
    check r.body == "abc"

  test "the h1 parser should decode a chunked body":
    let r = parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" &
                     "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
    check r.body == "abcde"

  test "the h1 parser should decode a multi-chunk body fed one byte at a time":
    # Stresses the read-cursor + feed compaction (the pos-cursor rewrite): every
    # feed carries a single byte, so line/chunk boundaries land mid-buffer and the
    # consumed prefix is compacted repeatedly.
    let raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" &
              "5\r\nhello\r\n6\r\n world\r\n1\r\n!\r\n0\r\n\r\n"
    var p = initH1Parser()
    for ch in raw:
      p.feed($ch)
    check p.finished
    check p.toResponse().body == "hello world!"

  test "the h1 parser should read a large chunked body fed in tiny fragments (#244)":
    # The read-cursor rewrite must stay linear: 256 KiB of body handed over in
    # 3-byte feeds is ~90k feeds, each of which used to memmove the whole remaining
    # buffer down. Also covers chunk data, chunk terminators and chunk-size lines
    # straddling feed boundaries.
    var body = newStringOfCap(256 * 1024)
    var i = 0
    while body.len < 256 * 1024:
      body.add($i & ",")
      inc i
    var raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    var off = 0
    while off < body.len:                       # many chunks, uneven sizes
      let n = min(1 + (off mod 7000), body.len - off)
      raw.add(fmt"{n:X}" & "\r\n" & body[off ..< off + n] & "\r\n")
      off += n
    raw.add("0\r\n\r\n")
    var p = initH1Parser()
    off = 0
    while off < raw.len:
      let n = min(3, raw.len - off)
      p.feed(raw.toOpenArray(off, off + n - 1))
      off += n
    check p.finished
    check p.keepAliveAfter()
    check p.toResponse().body == body

  test "the h1 parser should stream a chunk incrementally instead of buffering it whole (#244)":
    # A chunk larger than one read must not be held in the parser until complete:
    # the streaming path drains what has arrived, which is also what makes the
    # response size cap effective mid-chunk.
    var p = initH1Parser(streaming = true)
    p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n01234")
    check p.takeBody() == "01234"               # half a 10-byte chunk, already out
    check not p.finished
    p.feed("56789\r\n0\r\n\r\n")
    check p.takeBody() == "56789"
    check p.finished
    check p.keepAliveAfter()

  test "the h1 parser should hold a chunk's last byte back until its CRLF is verified (#244)":
    # Incremental delivery must not hand a streaming consumer a COMPLETE chunk on the
    # strength of its size line alone: the final byte waits for the terminator, so a
    # desynced or smuggled chunk can only ever deliver a strict prefix before the
    # framing error is raised.
    var p = initH1Parser(streaming = true)
    p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello")
    var got = p.takeBody()
    check got.len <= 4                          # all five bytes are here, four may go
    var msg = ""
    try:
      p.feed("XX0\r\n\r\n")                      # terminator is not CRLF
    except ValueError as e: msg = e.msg
    got.add p.takeBody()
    check "CRLF" in msg
    check got.len <= 4
    check "hello" notin got                     # the chunk never landed whole
    check not p.finished
    check not p.keepAliveAfter()

  test "the h1 parser should deliver nothing of a one-byte chunk ended by a bare LF (#244)":
    var p = initH1Parser(streaming = true)
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\n0\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "CRLF" in msg
    check p.takeBody() == ""
    check not p.keepAliveAfter()

  test "the h1 parser should not take bytes after a response for a part of it, nor reuse the connection (#244)":
    # A pooled connection can deliver the tail of the current response and the head
    # of whatever the server sends next in one read. The trailing bytes must not
    # join the body or unfinish the response. Nobody asked for them, so they must not
    # be taken for the answer to the next request either: the connection is done.
    var p = initH1Parser()
    p.feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" &
           "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
    check p.finished
    check p.toResponse().body == "hello"
    check not p.keepAliveAfter()
    var q = initH1Parser()                      # same, split across feeds
    q.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel")
    q.feed("lo\r\n0\r\n\r\nHTTP/1.1 204 No")
    check q.finished
    check q.toResponse().body == "hello"
    check not q.keepAliveAfter()

  test "the h1 parser should read a length body split across many feeds":
    var p = initH1Parser()
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"
    for ch in head: p.feed($ch)
    for ch in "0123456789": p.feed($ch)
    check p.finished
    check p.toResponse().body == "0123456789"

  test "the h1 parser should read a body until connection close when no length is given":
    let r = parseAll("HTTP/1.1 200 OK\r\n\r\nstreamed-to-eof")
    check r.body == "streamed-to-eof"

  test "the h1 parser should produce an empty body for a 204 response":
    let r = parseAll("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
    check r.status == 204
    check r.body == ""

  test "the h1 parser should look up headers case-insensitively":
    let r = parseAll("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n")
    check r.headers.get("CONTENT-TYPE") == "text/html"

  test "the h1 parser should skip a 103 Early Hints interim response before the final one":
    let r = parseAll(
      "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n" &
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    check r.status == 200
    check r.body == "hello"
    check not r.headers.contains("link")          # interim header did not leak

  test "the h1 parser should skip 100 Continue then read the final response":
    let r = parseAll(
      "HTTP/1.1 100 Continue\r\n\r\n" &
      "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
    check r.status == 204
    check r.body == ""

  test "the h1 parser should skip an interim response split across feeds":
    let r = parseAll("HTTP/1.1 100 Cont", "inue\r\n\r\nHTTP/1.1 200 OK\r\n",
                     "Content-Length: 2\r\n\r\nhi")
    check r.status == 200
    check r.body == "hi"

  test "the h1 parser should produce no body for a HEAD response despite Content-Length":
    # headRequest = true: the parser must complete on the headers alone, not block
    # waiting for the Content-Length bytes a HEAD reply never sends.
    var p = initH1Parser(headRequest = true)
    p.feed("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n")
    check p.finished
    let r = p.toResponse()
    check r.status == 200
    check r.body == ""
    check r.headers.get("content-length") == "42"   # header preserved

  test "the h1 parser should keep a HEAD response with keep-alive reusable":
    var p = initH1Parser(headRequest = true)
    p.feed("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\n")
    check p.finished
    check p.keepAliveAfter()

  test "the h1 parser should produce no body for 204 and 304 responses despite Content-Length":
    let a = parseAll("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n")
    check a.status == 204 and a.body == ""
    let b = parseAll("HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n")
    check b.status == 304 and b.body == ""

  test "the h1 parser should reject a negative Content-Length without crashing":
    # A peer-controlled negative length must raise (caught upstream), not slice
    # out of bounds into a RangeDefect crash (found by tests/fuzz).
    var p = initH1Parser()
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nContent-Length: -7\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "Content-Length" in msg

  test "the h1 parser should reject an overflowing chunk size without crashing":
    # parseHexInt wraps on overflow; the result must be bounds-checked before it
    # slices the buffer (found by tests/fuzz).
    var p = initH1Parser()
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n")
    except ValueError as e: msg = e.msg
    check "chunk size" in msg

  test "the h1 parser should take a chunk size for what it says, or refuse it (#518)":
    # Each was read as a size: the first two wrapped around, to 5 and to the last chunk.
    const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    for size in ["10000000000000005", "10000000000000000", "0x5", "#5", "0_5", "5_",
                 "+5", "-5", " 5", "5 5", "", ";a=b"]:
      checkpoint size
      expect ValueError:
        discard parseAll(head & size & "\r\nhello\r\n0\r\n\r\n")
    for size in ["5", "00000000000000000005", "5 ", "5;a=b", "5 \t;a"]:
      checkpoint size
      check parseAll(head & size & "\r\nhello\r\n0\r\n\r\n").body == "hello"

  test "the h1 parser should reject chunk data not terminated by CRLF (#244)":
    # The two bytes after chunk-data must be CRLF (RFC 9112 7.1). A missing CRLF is
    # a framing desync: without the check it is silently consumed, a corrupted body
    # is delivered, and the pooled connection can be left poisoned.
    var p = initH1Parser()
    var msg = ""
    try:
      # "abc" declared as a 3-byte chunk, but followed by "XX" instead of CRLF.
      p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "CRLF" in msg
    # The desynced response must never look complete or poolable: returning the
    # connection to the pool would leave the unread remainder on the wire, where the
    # next request on it parses stale body bytes as its status line.
    check not p.finished
    check not p.keepAliveAfter()

  test "the h1 parser should reject a bare-LF chunk terminator (#244)":
    # A lone LF after chunk-data is the same framing desync: one byte of the next
    # chunk-size line would be swallowed as the missing CR.
    var p = initH1Parser()
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\n0\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "CRLF" in msg
    check not p.keepAliveAfter()

  test "the h1 parser should reject a CR-only chunk terminator across feeds (#244)":
    # The terminator can straddle reads: the parser waits for both bytes, then
    # rejects "\r" followed by anything other than "\n".
    var p = initH1Parser()
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r")
      check not p.finished                # still waiting for the second byte
      p.feed("X0\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "CRLF" in msg
    check not p.keepAliveAfter()

  test "a chunked response whose chunks are properly terminated stays poolable (#244)":
    check parseKA("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" &
                  "3\r\nabc\r\n0\r\n\r\n")

  test "the h1 parser should reject Transfer-Encoding: chunked together with Content-Length (#271)":
    var p = initH1Parser()
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "Transfer-Encoding" in msg

  test "the h1 parser should reject a CR, LF or NUL inside a header or trailer":
    for bad in ["x: a\rb", "x: a\nb", "x: a\0b", "x\nset-cookie: a=b"]:
      checkpoint escape(bad)
      var p = initH1Parser()
      expect ValueError: p.feed("HTTP/1.1 200 OK\r\n" & bad & "\r\nContent-Length: 0\r\n\r\n")
      p = initH1Parser()
      expect ValueError:
        p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" & bad & "\r\n\r\n")

  test "the h1 parser should join a folded line to its field (#520)":
    # Taken by itself, the second line was a field of its own, or was lost.
    let r = parseAll("HTTP/1.1 200 OK\r\nX-Echo: a\r\n Content-Length: 1\r\n" &
      "X-Sid: b \t\r\n\t  Set-Cookie: sid=evil \r\n  \r\nContent-Length: 5\r\n\r\nhello")
    check r.body == "hello"
    check r.headers.get("x-echo") == "a Content-Length: 1"
    check r.headers.get("x-sid") == "b Set-Cookie: sid=evil"
    check r.headers.len == 3
    let t = parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" &
                     "X: a,\r\n b: c\r\n\r\n")
    check t.trailers.get("x") == "a, b: c"
    check t.trailers.len == 1

  test "the h1 parser should reject a continuation of nothing (#520)":
    expect ValueError:
      discard parseAll("HTTP/1.1 200 OK\r\n X: a\r\nContent-Length: 0\r\n\r\n")
    expect ValueError:
      discard parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n X: a\r\n\r\n")

  test "the h1 parser should reject a status that is not three digits":
    for bad in ["+20", "2_0", "20", "2000", "-20"]:
      checkpoint bad
      var p = initH1Parser()
      expect ValueError: p.feed("HTTP/1.1 " & bad & " OK\r\n\r\n")

  test "the h1 parser should reject what is not a status line (#525)":
    for bad in ["foo 200 OK", "HTTP/9.9 200 OK", "HTTP/1. 200 OK", "HTTP/1.x 200 OK",
                "http/1.1 200 OK", "HTTP/1.1 000 OK", "HTTP/1.1 099 OK", "HTTP/1.1 200OK",
                "HTTP/1.1  200 OK", "HTTP/1.1\t200 OK", "HTTP/1.1 200\tOK", "HTTP/1.1", ""]:
      checkpoint bad
      expect ValueError: discard parseAll(bad & "\r\nContent-Length: 0\r\n\r\n")
    for (line, reason) in {"HTTP/1.1 200": "", "HTTP/1.0 200 ": "", "HTTP/1.1 999 a  b": "a  b"}:
      checkpoint line
      check parseAll(line & "\r\nContent-Length: 0\r\n\r\n").reason == reason

  test "the h1 parser should reject a malformed header or trailer line (#525)":
    for bad in ["no colon", ": no name", "a b: c", "X : a", "\x0bX: a", "\xe9: a", "X@: a"]:
      checkpoint bad
      expect ValueError:
        discard parseAll("HTTP/1.1 200 OK\r\n" & bad & "\r\nContent-Length: 0\r\n\r\n")
      expect ValueError:
        discard parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" &
                         bad & "\r\n\r\n")
    # Only SP and HTAB may surround a value.
    expect ValueError: discard parseAll("HTTP/1.1 200 OK\r\nContent-Length: \x0b5\r\n\r\nhello")
    let r = parseAll("HTTP/1.1 200 OK\r\n!#$%&'*+-.^_`|~9: \t\x0ca \t\r\nEmpty:\r\n" &
                     "Content-Length: 0\r\n\r\n")
    check r.headers.get("!#$%&'*+-.^_`|~9") == "\x0ca"
    check r.headers.contains("empty")

  test "bytes that cannot be an HTTP/1 response should fail at once (#525)":
    # None of these ends a line, or ends it with a CR as well: the parser waited for more.
    for bad in ["\0\0\x12\x04\0\0\0\0\0", "SSH-2.0-x", "HTTP/2", "<html>",
                "HTTP/1.1 200 OK\n", "HTTP/1.1 200 OK\nContent-Length: 0\n\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 0\n"]:
      checkpoint escape(bad)
      expect ValueError:
        var p = initH1Parser()
        p.feed(bad)
      expect ValueError:
        var p = initH1Parser()
        for c in bad: p.feed($c)
      expect IOError:                  # the reader of the WebSocket handshake
        var start, scanned = 0
        discard finalHeadEnd(bad, start, scanned)
      expect IOError:
        var start, scanned = 0
        discard finalHeadEnd("HTTP/1.1 103 Early Hints\r\n\r\n" & bad, start, scanned)
    # Nor is what follows the head: these are the first WebSocket frames.
    for split in [false, true]:
      const head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
      var buf = ""
      var scanned = 0
      if split:
        buf = head[0 .. ^3]
        check scanHeadEnd(buf, scanned) == -1
      buf = head & "\x81\x0a0123456789\n\n"
      check scanHeadEnd(buf, scanned) == head.len - 4
    # Split anywhere, a good head is no error.
    var p = initH1Parser()
    for c in "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n":
      p.feed($c)
    check p.finished

  test "the h1 parser should reject conflicting Content-Length values (#271)":
    var p = initH1Parser()
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "Content-Length" in msg

  test "the h1 parser should collapse duplicate agreeing Content-Length values (#271)":
    let r = parseAll("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc")
    check r.body == "abc"

  test "the h1 parser should refuse an empty Content-Length, whatever stands beside it":
    # Another recipient may take the response for one without a length.
    for lines in ["\r\n", "\r\nContent-Length: 5\r\n", " 5\r\nContent-Length:\r\n"]:
      checkpoint escape(lines)
      expect ValueError:
        discard parseAll("HTTP/1.1 200 OK\r\nContent-Length:" & lines & "\r\nhello")

  test "the h1 parser should reject a signed Content-Length (#271)":
    var p = initH1Parser()
    var msg = ""
    try:
      p.feed("HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n")
    except ValueError as e: msg = e.msg
    check "Content-Length" in msg

  test "the h1 parser should refuse a transfer coding other than chunked (#271, #519)":
    # Each of these was a good 200, with the coded bytes or the chunk framing as its body.
    for te in ["not-chunked", "chunked, gzip", "gzip, chunked", "foo", "chunked, chunked",
               "chunked;q=1", "gzip\r\nTransfer-Encoding: chunked",
               "chunked\r\nTransfer-Encoding: gzip", "chunked\r\nTransfer-Encoding: chunked",
               "\x0Bchunked", "identity, chunked\x0C"]:
      checkpoint escape(te)
      var msg = ""
      try:
        discard parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: " & te &
                         "\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
      except ValueError as e: msg = e.msg
      check "unsupported Transfer-Encoding" in msg

  test "the h1 parser should read every Transfer-Encoding line (#519)":
    const chunks = "\r\n5\r\nhello\r\n0\r\n\r\n"
    for te in ["\r\nTransfer-Encoding: chunked", ", Chunked ,", "identity, chunked"]:
      checkpoint escape(te)
      check parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: " & te & "\r\n" &
                     chunks).body == "hello"
    expect ValueError:         # an empty first line hid the ambiguity from the check
      discard parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n" &
        "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n" & chunks)
    check parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n" &
      "Content-Length: 5\r\n\r\nhello").body == "hello"
    # Nor may anything follow the chunks, not even a coding that changes nothing (#629).
    for te in ["chunked, identity", "chunked\r\nTransfer-Encoding: identity"]:
      checkpoint escape(te)
      expect ValueError:
        discard parseAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: " & te & "\r\n" & chunks)
    # A response without content is not framed at all.
    check parseAll("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\n\r\n").status == 304

  test "a length next to a Transfer-Encoding does not keep the connection (#629)":
    for te in ["identity", "", " , Identity"]:
      checkpoint escape(te)
      for fields in ["Transfer-Encoding: " & te & "\r\nContent-Length: 5",
                     "Content-Length: 5\r\nTransfer-Encoding: " & te]:
        var p = initH1Parser()
        p.feed("HTTP/1.1 200 OK\r\n" & fields & "\r\n\r\nhello")
        check p.finished and p.takeResponse().body == "hello"
        check not p.keepAliveAfter()
      var p = initH1Parser()               # without a length it ends with the connection
      p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: " & te & "\r\n\r\nhello")
      check not p.finished and p.untilCloseBody
    var p = initH1Parser()
    p.feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    check p.keepAliveAfter()

  test "a response should count as begun from its first byte on (#526)":
    var p = initH1Parser()
    check not p.responseBegan
    p.feed("H")
    check p.responseBegan
    check not p.answered               # an Expect: 100-continue waits for all of a head
    p.feed("TTP/1.1 100 Continue\r\n")
    check p.responseBegan and not p.answered
    p.feed("\r\n")
    check p.responseBegan and p.answered and not p.headersReady

  test "limitBody should end a body as soon as it is over the limit (#516)":
    const length = "HTTP/1.1 200 OK\r\nContent-Length: "
    for (head, chunk) in {"HTTP/1.1 200 OK\r\n\r\n": "0123456789",
                          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n":
                            "a\r\n0123456789\r\n"}:
      checkpoint escape(head)
      var p = initH1Parser()
      p.feed(head)
      p.limitBody(100)
      for i in 0 ..< 10: p.feed(chunk)
      expect ResponseTooLargeError: p.feed(chunk)
    var p = initH1Parser()                     # no byte of it needs to arrive
    p.feed(length & "101\r\n\r\n")
    expect ResponseTooLargeError: p.limitBody(100)
    p = initH1Parser()                         # what came with the headers counts too
    p.feed("HTTP/1.1 200 OK\r\n\r\n" & 'x'.repeat(101))
    expect ResponseTooLargeError: p.limitBody(100)

  test "limitBody should leave room for an encoded body that decodes to less (#516)":
    const head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
    for framing in ["Content-Length: 1023\r\n", ""]:
      var p = initH1Parser()                   # 1000 bytes that do not compress
      p.feed(head & framing & "\r\n")
      p.limitBody(1000)
      p.feed('x'.repeat(1023))
      check p.toResponse.body.len == 1023
      p = initH1Parser()                       # no limit stays none
      p.feed(head & framing & "\r\n")
      p.limitBody(0)
    var p = initH1Parser()
    p.feed(head & "\r\n")
    p.limitBody(1000)
    p.feed('x'.repeat(wireCap(1000)))
    expect ResponseTooLargeError: p.feed("x")
    p = initH1Parser()
    p.feed(head & "Content-Length: " & $(wireCap(1000) + 1) & "\r\n\r\n")
    try:
      p.limitBody(1000)
      check false
    except ResponseTooLargeError as e:         # it names the limit that the caller has set
      check "(1000)" in e.msg
    check wireCap(int.high) == int.high

  test "limitBody should allow a body up to the limit, and any length without a body (#516)":
    for (head, isHead) in {"200 OK": true, "304 Not Modified": false, "204 No Content": false}:
      var p = initH1Parser(headRequest = isHead)
      p.feed("HTTP/1.1 " & head & "\r\nContent-Length: 1000\r\n\r\n")
      p.limitBody(100)
      check p.finished
    for limit in [100, 0]:
      var p = initH1Parser()
      p.feed("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" & 'x'.repeat(50))
      p.limitBody(limit)
      p.feed('x'.repeat(50))
      check p.toResponse().body.len == 100

  test "untilCloseBody should mark only a body delimited by the close itself (#426)":
    # The engine keys the unclean-EOF rejection off this: a body with no framing of
    # its own is complete only if the close that ended it was authenticated, while a
    # length- or chunk-delimited body is checked by the parser instead.
    var p = initH1Parser()
    p.feed("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial")
    check p.untilCloseBody()
    check not p.finished
    p.eof()
    check p.finished                       # the close is what ends this body
    var q = initH1Parser()
    q.feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    check not q.untilCloseBody()
    var r = initH1Parser()
    r.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    check not r.untilCloseBody()

  test "keepAliveAfter should see a second Connection: close line (#272)":
    check not parseKA("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" &
                      "Connection: keep-alive\r\nConnection: close\r\n\r\n")

  test "keepAliveAfter should reuse a plain keep-alive response (#272)":
    check parseKA("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")

  test "keepAliveAfter should retire a connection whose request body was skipped (#392)":
    # An expect-gated upload the server answered (413/401/417) before the body went
    # out: the response is complete and self-delimited, but the peer may still be
    # waiting for that body and would read the NEXT request on this connection as it.
    var p = initH1Parser()
    p.feed("HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nno")
    check p.finished
    check p.keepAliveAfter()             # reusable on its own terms...
    p.markBodySkipped()
    check not p.keepAliveAfter()         # ...but not with a body still owed

suite "h1 header-size cap and incremental line scan (#406)":
  # The parser used to put no bound on the line it was accumulating and to rescan
  # from the read cursor on every feed, so a peer that opened a header and then
  # streamed non-CRLF bytes forever grew `buf` without limit at quadratic CPU cost.

  const blob = 8 * 1024
  let floods = maxHeaderListBytes div blob + 2   # enough feeds to pass the cap

  test "an unterminated header line past the cap should raise HeaderTooLargeError":
    var p = initH1Parser()
    p.feed("HTTP/1.1 200 OK\r\nX: ")            # a field that never ends
    var msg = ""
    try:
      for _ in 0 ..< floods: p.feed(repeat('x', blob))
    except HeaderTooLargeError as e: msg = e.msg
    check "maxHeaderListBytes" in msg
    check not p.finished

  test "an unterminated status line past the cap should raise HeaderTooLargeError":
    var p = initH1Parser()
    p.feed("HTTP/1.1 ")
    expect HeaderTooLargeError:
      for _ in 0 ..< floods: p.feed(repeat('H', blob))

  test "an unterminated chunk-size line past the cap should raise HeaderTooLargeError":
    var p = initH1Parser()
    p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
    check p.headersReady                        # the head is in; the chunk size is not
    var msg = ""
    try:
      for _ in 0 ..< floods: p.feed(repeat('0', blob))
    except HeaderTooLargeError as e: msg = e.msg
    check "maxHeaderListBytes" in msg
    check not p.finished                        # so the connection is never pooled
    check not p.keepAliveAfter()

  test "an unterminated trailer line past the cap should raise HeaderTooLargeError":
    var p = initH1Parser()
    p.feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nT: ")
    expect HeaderTooLargeError:
      for _ in 0 ..< floods: p.feed(repeat('t', blob))

  test "a header section exactly at the cap should still parse":
    const status = "HTTP/1.1 200 OK\r\n"
    const clen = "Content-Length: 2\r\n"
    # status line + Content-Length + the long field + the terminating blank line,
    # summing to exactly maxHeaderListBytes: the cap rejects only what passes it.
    let padLen = maxHeaderListBytes - status.len - clen.len - "X: \r\n".len - 2
    let head = status & clen & "X: " & repeat('x', padLen) & "\r\n\r\n"
    check head.len == maxHeaderListBytes
    var p = initH1Parser()
    p.feed(head & "hi")
    check p.finished
    let r = p.toResponse()
    check r.status == 200
    check r.body == "hi"
    check r.headers.get("x").len == padLen

    var over = initH1Parser()                   # one byte more is a flood
    expect HeaderTooLargeError:
      over.feed(status & clen & "X: " & repeat('x', padLen + 1) & "\r\n\r\n")

  test "a head split across one-byte feeds should still parse":
    # The scan cursor resumes from the previous offset, so every CRLF here straddles
    # a feed boundary ("\r" ends one feed, "\n" starts the next). Backing the resume
    # point up by one byte is what keeps that terminator visible.
    let wire = "HTTP/1.1 200 OK\r\nX-Long: " & repeat('v', 5000) &
               "\r\nContent-Length: 5\r\n\r\nhello"
    var p = initH1Parser()
    for ch in wire: p.feed([ch])
    check p.finished
    let r = p.toResponse()
    check r.headers.get("x-long").len == 5000
    check r.body == "hello"

  test "a chunked response fed one byte at a time should still parse":
    # Exercises the cursor across every line-oriented state and the body states that
    # move `pos` past it, plus the buffer compaction that shifts both.
    let wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" &
               "5\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n"
    var p = initH1Parser()
    for ch in wire: p.feed([ch])
    check p.finished
    check p.toResponse().body == "hello world"
    check p.trailers.get("x-t") == "1"

  test "many small header lines should not add up past the cap":
    # Each line is terminated, so the per-line check never fires; the section total
    # is what bounds a peer that dribbles endless tiny fields.
    var p = initH1Parser()
    p.feed("HTTP/1.1 200 OK\r\n")
    expect HeaderTooLargeError:
      for _ in 0 ..< maxHeaderListBytes: p.feed("X: y\r\n")

suite "h1 head scan (#406)":
  # The shared helper the WebSocket handshake readers use in place of a
  # `while "\r\n\r\n" notin buf` loop.

  test "scanHeadEnd should find a terminator that straddles read boundaries":
    let head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nFRAMES"
    var buf = ""
    var scanned = 0
    var idx = -1
    for ch in head:                    # one byte per "read": every resume is a straddle
      buf.add ch
      idx = scanHeadEnd(buf, scanned)
      if idx >= 0: break
    check idx == head.find("\r\n\r\n")
    check buf.len == idx + 4           # stopped on the blank line, no byte over-read

  test "scanHeadEnd should cap an endless head with no blank line":
    var buf = "HTTP/1.1 101 "
    var scanned = 0
    var msg = ""
    try:
      while true:
        buf.add repeat('x', 8192)
        discard scanHeadEnd(buf, scanned)
    except HeaderTooLargeError as e: msg = e.msg
    check "maxHeaderListBytes" in msg
    check buf.len <= maxHeaderListBytes + 8192   # it stopped, it did not grow on

  test "finalHeadEnd should pass over interim heads, but not over a 101":
    const interim = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\na: b\r\n\r\n"
    for final in ["HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
                  "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.0 403 No\r\n\r\n"]:
      for step in [1, 7, 1000]:
        checkpoint final.escape & " " & $step
        let wire = interim & final & "FRAMES"
        var buf = ""
        var start, scanned = 0
        var idx = -1
        while idx < 0:
          buf.add wire[buf.len ..< min(buf.len + step, wire.len)]
          idx = finalHeadEnd(buf, start, scanned)
        check start == interim.len
        check buf[start ..< idx + 4] == final

  test "finalHeadEnd should cap interim heads that never end":
    var buf = ""
    var start, scanned = 0
    expect HeaderTooLargeError:
      while buf.len <= maxHeaderListBytes + 8192:
        buf.add repeat("HTTP/1.1 103 Early Hints\r\n\r\n", 200)
        discard finalHeadEnd(buf, start, scanned)

suite "url port parsing":
  test "an explicit port and the scheme defaults parse":
    check parseUrl("http://h:8080/").port == 8080
    check parseUrl("http://h/").port == 80
    check parseUrl("https://h/").port == 443

  test "a non-numeric port raises ValueError, not a cryptic parse error":
    expect ValueError: discard parseUrl("http://h:80x/").port

  test "an out-of-range port raises ValueError":
    expect ValueError: discard parseUrl("http://h:99999/").port
    expect ValueError: discard parseUrl("http://h:99999999999999999999/").port
