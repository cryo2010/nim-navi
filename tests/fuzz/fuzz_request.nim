## Fuzz target: what navi sends, made of values from the caller.
##
## An application passes on values that it got from its users, so any of them may be hostile.
## navi has to refuse a request or send one that a strict reader takes for exactly that
## request: one request line, the fields that were given, one length, nothing after it.
import std/[strutils, tables]
import navi/core/[h2glue, headers, multipart, request, url]
import navi/proto/[h1, ws]
include ./fuzzlib

proc lines(head: string): seq[string] =
  ## The lines of a head, without the blank one at its end. Each ends with CRLF, and neither
  ## half of that is anywhere else.
  doAssert head.endsWith("\r\n\r\n"), "the head does not end"
  result = head[0 ..< head.len - 4].split("\r\n")
  for line in result: doAssert line.len > 0 and not hasCtlChars(line), "line " & line.escape

proc fields(lines: seq[string]): Headers =
  for line in lines[1 .. ^1]:
    let (name, value, ok) = parseHeaderLine(line)
    doAssert ok, "field " & line.escape
    for c in name: doAssert c in Letters + Digits + {'!', '#', '$', '%', '&', '\'', '*', '+', '-',
      '.', '^', '_', '`', '|', '~'}, "a name that others read differently: " & name.escape
    result.add(name, value)

proc checkLine(line, verb, target: string) =
  let parts = line.split(' ')
  doAssert parts == @[verb, target, "HTTP/1.1"], "request line " & line.escape
  doAssert target.len > 0 and not target.contains({'\0' .. ' ', '\x7F' .. '\xFF'})

proc checkH1(req: Request) =
  let wire = try: serializeRequest(req)
             except ValueError: return           # a Transfer-Encoding of the caller's
  doAssert wire.endsWith(req.body)
  let all = wire[0 ..< wire.len - req.body.len].lines
  checkLine(all[0], $req.verb, req.url.requestTarget)
  let sent = all.fields
  doAssert not sent.contains("transfer-encoding")
  doAssert not sent.contains("proxy-authorization"), "the origin gets the proxy's password"
  let lengths = sent.getAll("content-length")
  if req.body.len > 0 or lengths.len > 0: doAssert lengths == @[$req.body.len], $lengths
  doAssert sent.getAll("host").len == max(1, req.headers.getAll("host").len)
  for option in sent.getAll("connection").join(",").split(','):
    doAssert option.strip.toLowerAscii notin ["content-length", "transfer-encoding", "host"]
  # All that was given, with its value.
  var left: CountTable[(string, string)]
  for (k, v) in sent.pairs: left.inc (k.toLowerAscii, v)
  for (k, v) in req.headers.pairs:
    if k.toLowerAscii in ["connection", "content-length", "proxy-authorization"]: continue
    let f = (k.toLowerAscii, v.strip(chars = {' ', '\t'}))
    doAssert left[f] > 0, "lost or changed: " & k.escape & ": " & v.escape
    left.inc f, -1
  # Nothing but what was given, and what navi adds.
  var given: CountTable[string]
  for (k, v) in req.headers.pairs: given.inc k.toLowerAscii
  for (k, v) in sent.pairs:
    let name = k.toLowerAscii
    doAssert given[name] > 0 or name in ["host", "content-length"], "field " & k.escape
    given.inc name, -1

proc checkToProxy(req: Request) =
  ## The form for an HTTP proxy, which gets the password of the connection or the caller's.
  var req = req
  req.absoluteForm = true
  let head = try: serializeHead(req, proxyAuth = "Basic eDp5")
             except ValueError: return
  # (The host, which may be UTF-8, goes out as it is, here and in the Host field.)
  let origin = "http" & (if req.url.isTls: "s" else: "") & "://" & req.url.authority
  let line = head.lines[0]
  doAssert line.startsWith($req.verb & " " & origin & "/"), line.escape
  checkLine($req.verb & " " & line[len($req.verb) + 1 + origin.len .. ^1], $req.verb, req.url.requestTarget)
  let given = req.headers.getAll("proxy-authorization")
  let sent = head.lines.fields.getAll("proxy-authorization")
  doAssert sent.len == max(1, given.len), $sent
  if given.len == 0: doAssert sent == @["Basic eDp5"]

proc checkChunked(req: Request) =
  let head = try: serializeHead(req, chunked = true, expectContinue = true)
             except ValueError: return
  let sent = head.lines.fields
  doAssert not sent.contains("content-length"), "two framings"
  let codings = sent.getAll("transfer-encoding").join(",").split(',')
  doAssert codings[^1].strip.toLowerAscii == "chunked"
  for c in codings: doAssert c.strip.len > 0, "an empty coding"
  for c in codings[0 .. ^2]: doAssert c.strip.toLowerAscii != "chunked"
  for (k, v) in req.trailers.pairs:
    if isForbiddenTrailer(k) and not req.headers.contains("trailer"):
      doAssert k.toLowerAscii notin sent.get("trailer").toLowerAscii.split(", ")

proc checkEnd(req: Request) =
  let tail = finalChunk(req.trailers)
  doAssert tail.startsWith("0\r\n") and tail.endsWith("\r\n\r\n")
  if tail == "0\r\n\r\n": return
  for (k, v) in fields(tail.lines).pairs:
    doAssert k.toLowerAscii notin ["content-length", "transfer-encoding", "host", "trailer",
      "connection", "te", "upgrade"], k & " as a trailer"

proc checkPairs(pairs: seq[(string, string)], pseudo: int) =
  ## RFC 9113 8.2: what makes a message malformed.
  for i, (k, v) in pairs:
    doAssert k.startsWith(':') == (i < pseudo), "pseudo-header " & k.escape & " at " & $i
    doAssert k == k.toLowerAscii and not hasCtlChars(k) and not hasCtlChars(v)
    doAssert v == v.strip(chars = {' ', '\t'}), "blanks around " & k
    doAssert k notin ["connection", "transfer-encoding", "keep-alive", "upgrade", "host",
                      "proxy-connection", "proxy-authorization"], k & " over HTTP/2"
    if k == "te": doAssert v.toLowerAscii == "trailers"

proc checkNominated(given: Headers, pairs: seq[(string, string)]) =
  ## What a `Connection` header names is not for the other side of a gateway.
  for option in given.getAll("connection").join(",").split(','):
    let name = option.strip(chars = {' ', '\t'}).toLowerAscii
    # (navi adds these itself, and a pseudo-header is no field that an option can name.)
    if name in ["connection", "content-length", "host", "upgrade"] or name.startsWith("sec-websocket-") or
       name.startsWith(':'): continue
    for (k, v) in pairs: doAssert k != name, "nominated " & k

proc checkH2(req: Request) =
  let pairs = h2HeaderList(req)
  checkPairs(pairs, 4)
  doAssert pairs[0 .. 3] == @[(":method", $req.verb),
    (":scheme", if req.url.isTls: "https" else: "http"),
    (":path", req.url.requestTarget), (":authority", req.url.authority)]
  let hop = req.headers.getAll("connection").join(",").toLowerAscii
  for (k, v) in req.headers.pairs:
    let name = k.toLowerAscii
    if name notin ["connection", "content-length", "transfer-encoding", "host", "upgrade", "te",
                   "keep-alive", "proxy-connection", "proxy-authorization"] and name notin hop:
      doAssert (name, v.strip(chars = {' ', '\t'})) in pairs, "lost: " & k
  checkNominated(req.headers, pairs)
  var lengths = 0
  for (k, v) in pairs:
    if k == "content-length":
      inc lengths
      doAssert v == $req.body.len
  doAssert lengths <= 1
  checkPairs(h3HeaderList(req), 0)
  let trailers = h2TrailerList(req)
  checkPairs(trailers, 0)
  for (k, v) in trailers: doAssert not isForbiddenTrailer(k)

proc checkHandshakes(url: string, extra: Headers) =
  let u = try: parseWsUrl(url)
          except UrlError: return
  let head = try: upgradeRequest(u, "a2V5", extra)
             except ValueError: return
  let all = head.lines
  checkLine(all[0], "GET", u.requestTarget)
  let sent = all.fields
  for name in ["host", "connection", "upgrade", "sec-websocket-key",
               "sec-websocket-version"]:
    doAssert sent.getAll(name).len == 1, name & " " & $sent.getAll(name).len & " times"
  for name in ["content-length", "transfer-encoding", "proxy-authorization"]:
    doAssert not sent.contains(name), name & " in a handshake"
  var lower: seq[(string, string)]
  for (k, v) in sent.pairs: lower.add (k.toLowerAscii, v)
  checkNominated(extra, lower)
  doAssert not sent.contains("te") and not sent.contains("keep-alive")
  let fields = wsExtraFields(extra)              # all that goes over HTTP/3
  checkPairs(fields, 0)
  checkNominated(extra, fields)
  checkPairs(h2ConnectHeaderList(u, "websocket", initHeaders(fields)), 5)

proc checkMultipart(parts: Multipart) =
  let (body, contentType) = try: encodeMultipart(parts)
                            except ValueError: return
  const prefix = "multipart/form-data; boundary="
  doAssert contentType.startsWith(prefix)
  let mark = "--" & contentType[prefix.len .. ^1]
  # Read as RFC 2046 5.1.1 has it.
  let pieces = ("\r\n" & body).split("\r\n" & mark)
  doAssert pieces.len == parts.len + 2, $(pieces.len - 2) & " parts for " & $parts.len
  doAssert pieces[0] == "" and pieces[^1] == "--\r\n"
  for i, part in parts:
    doAssert pieces[i + 1].startsWith("\r\n")
    let piece = pieces[i + 1][2 .. ^1]
    let gap = piece.find("\r\n\r\n")
    doAssert gap >= 0 and piece[gap + 4 .. ^1] == part.content, "the content of a part"
    let head = piece[0 .. gap + 3].lines
    doAssert head.len == 1 + ord(part.contentType.len > 0 or part.filename.len > 0)
    let disposition = head[0]
    doAssert disposition.startsWith("Content-Disposition: form-data; name=\"")
    doAssert disposition.count('"') == (if part.filename.len > 0: 4 else: 2), disposition

fuzzMain:
  var cur = Cursor(data: input)
  let opts = cur.nextByte
  let target = cur.nextPart
  var texts: seq[string]
  while not cur.done and texts.len < 64: texts.add cur.nextPart
  var at = 0
  proc pairs(n: int): seq[(string, string)] =
    for _ in 0 ..< n:
      if at + 1 < texts.len: result.add (texts[at], texts[at + 1])
      at += 2
  var config = NaviConfigBase(decompress: true, maxRedirects: 20)
  if (opts and 1) != 0: config.auth = basicAuth(target, target)
  if (opts and 2) != 0: config.prefixUrl = "https://api.test/v1?k=1"
  let headers = initHeaders(pairs(1 + (opts shr 2 and 3)))
  let trailers = initHeaders(pairs(opts shr 4 and 1))
  let params = pairs(opts shr 5 and 1)
  let form = pairs(opts shr 6 and 1)
  checkHandshakes(target, headers)
  var parts: Multipart
  for (a, b) in pairs(4): parts.add MultipartPart(name: a, content: b, filename: b,
                                                  contentType: a)
  for (a, b) in pairs(4): parts.add field(a, b)
  checkMultipart(parts)
  let verb = if (opts and 128) != 0: GET else: POST
  try:
    let req = buildRequest(config, verb, target, headers, toBody(target), form, params,
                           trailers)
    validateRequest(req)
    if (opts and 2) != 0 and "://" notin target:
      doAssert req.url.host == "api.test", "the prefix was ignored for " & target.escape
    checkH1(req)
    checkToProxy(req)
    checkChunked(req)
    checkEnd(req)
    checkH2(req)
  except ValueError: discard                     # refused (UrlError is one, too)
