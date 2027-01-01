## Case-insensitive, order-preserving header collection.
##
## HTTP header field names are case-insensitive (RFC 9110 §5.1). We keep
## insertion order for stable serialization and allow repeated fields.

import std/strutils

const maxHeaderListBytes* = 128 * 1024
  ## Cap on one message's accumulated header section, shared by every protocol so
  ## a peer cannot grow navi's parse buffers without bound.
  ##
  ## h2 applies it to a (compressed) header block, and takes in up to eight times as much
  ## to keep the connection's HPACK table in step (see `maxHeaderWire` there). h1
  ## applies it to the bytes of the status line plus header fields it has accumulated
  ## without seeing the terminating blank line, and to a single chunk-size or trailer
  ## line, bounding a peer that never sends CRLF; the WebSocket handshake readers apply it to the 101
  ## response head. Generous for real headers: what exceeds it is a flood, not a
  ## message, and is rejected with a `HeaderTooLargeError`.

type
  Headers* = object
    fields: seq[(string, string)]

proc initHeaders*(pairs: openArray[(string, string)] = []): Headers =
  ## Create a header set from name/value pairs.
  for (k, v) in pairs:
    result.fields.add((k, v))

proc len*(h: Headers): int {.inline.} = h.fields.len

proc add*(h: var Headers, name, value: string) =
  ## Append a header, keeping any existing field of the same name.
  h.fields.add((name, value))

proc `[]=`*(h: var Headers, name, value: string) =
  ## Set a header, replacing all existing fields of the same name.
  var written = false
  var i = 0
  while i < h.fields.len:
    if cmpIgnoreCase(h.fields[i][0], name) == 0:
      if written:
        h.fields.delete(i)
        continue
      h.fields[i] = (name, value)
      written = true
    inc i
  if not written:
    h.fields.add((name, value))

proc contentEncoding*(fields: openArray[(string, string)]): string =
  ## The Content-Encoding, "" if there is none. It is a list, which may be spread over
  ## several lines (RFC 9110 5.3).
  for (k, v) in fields:
    if cmpIgnoreCase(k, "content-encoding") == 0:
      if result.len > 0: result.add ", "
      result.add v

proc contentEncoding*(h: Headers): string = h.fields.contentEncoding

proc wireCap*(cap: int): int =
  ## How much of a compressed body to hold as it came from the server, for a
  ## `maxResponseBytes` of `cap`, which counts what it decodes to. That is usually more, but
  ## a body which does not compress is a bit larger encoded.
  if cap > (int.high - 64 * 1024) div 2: int.high
  else: 2 * cap + 64 * 1024

proc hasCtlChars*(s: string): bool =
  ## True when `s` carries a CR, LF, or NUL. Such a character in a header name or
  ## value (or in the request target or Host) splits an HTTP/1.1 message: the peer
  ## reads the bytes after the CRLF as further header lines, or as a whole
  ## smuggled request. `validateRequest` applies this to every request the engine
  ## dispatches; the WebSocket opening handshake never builds a `Request`, so
  ## `checkHandshake` applies it there.
  for c in s:
    if c in {'\r', '\n', '\0'}: return true
  false

const blanks* = {' ', '\t'}     # OWS, RFC 9110 5.6.3; `strip` takes VT, FF and more by default

proc isToken(s: string): bool =
  ## Whether `s` can be a field name (RFC 9110 5.6.2).
  s.len > 0 and s.allCharsInSet({'!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^',
                                 '_', '`', '|', '~'} + Digits + Letters)

proc validateField*(what, name, value: string) =
  ## Raise for a field that must not be sent: one that would start another field or
  ## request, or that recipients read differently.
  if not isToken(name):
    raise newException(ValueError,
      "navi: invalid " & what & " name '" & name & "' (not a token, RFC 9110 5.1)")
  if hasCtlChars(value):
    raise newException(ValueError,
      "navi: invalid " & what & " '" & name & "' (value contains CR, LF, or NUL)")

proc parseHeaderLine*(line: string): tuple[name, value: string, ok: bool] =
  ## Split one HTTP/1.x field line ("Name: value") at the first colon, without the blanks
  ## around the value. `ok` is false when there is no colon, or no field name before it
  ## (RFC 9112 5; a blank before the colon is not allowed either).
  let colon = line.find(':')
  if colon > 0 and isToken(line[0 ..< colon]):
    (line[0 ..< colon], line[colon + 1 .. ^1].strip(chars = blanks), true)
  else:
    ("", "", false)

proc parseStatusLine*(line: string): tuple[version: string, status: int, reason: string] =
  ## E.g. "HTTP/1.1 200 OK". Some servers leave out the blank after the status along with
  ## the reason.
  const digits = 9 .. 11
  if line.len < 12 or not line.startsWith("HTTP/1.") or line[7] notin Digits or
     line[8] != ' ' or not line[digits].allCharsInSet(Digits) or line[9] == '0' or
     (line.len > 12 and line[12] != ' '):
    raise newException(ValueError, "h1: malformed status line: " & line)
  (line[0 .. 7], parseInt(line[digits]), line[min(13, line.len) .. ^1])

proc addFieldLine*(fields: var Headers, held: var string, line: string) =
  ## Take one line of an HTTP/1.x header or trailer section; "" ends the section. A line
  ## goes into `fields` once the next one is there: `held` keeps it until then, as that one
  ## may continue it. Such a fold (obs-fold, RFC 9112 5.2) becomes a blank in the value.
  ## Taken by itself it would be a field of its own, one the sender did not write.
  if line.len > 0 and line[0] in blanks:
    if held.len == 0:
      raise newException(ValueError, "h1: the first header line is a continuation")
    held.setLen(held.strip(leading = false, chars = blanks).len)
    held.add ' '
    held.add line.strip(chars = blanks)
    return
  if held.len > 0:
    let (name, value, ok) = parseHeaderLine(held)
    if not ok:
      raise newException(ValueError, "h1: malformed header line: " & held)
    fields.add(name, value)
  held = line

proc parseSeconds*(s: string): int =
  ## The seconds of a field such as `Retry-After: 120` or `max-age=60`, or -1 if `s` is
  ## not a row of digits. The sender picks the number, so one that is too large stands for
  ## the largest here (RFC 9111 1.2.2): about 68 years, which every `int` can hold. On js
  ## `parseInt` stops there as well, but with a `ValueError`.
  const most = high(int32).int
  if s.len == 0: return -1
  for c in s:
    if c notin Digits: return -1
    let d = ord(c) - ord('0')
    result = if result > (most - d) div 10: most else: result * 10 + d

proc splitParam*(part: string): tuple[key, value: string, hasValue: bool] =
  ## Split one delimited `key=value` token at its FIRST `=`, returning the raw
  ## (unstripped, unlowered) key and value so each caller can apply its own
  ## trimming and case rules. `hasValue` is false when there is no `=` at all,
  ## in which case `key` is the whole token and `value` is "" (a valueless
  ## attribute such as Set-Cookie `Secure`). A leading `=` yields an empty key.
  ##
  ## Used by the Set-Cookie attribute parser, which pre-splits the list on its
  ## own delimiter (`;`) and then needs the first-`=` cut per token. Splitting
  ## only on the FIRST `=` keeps any `=` in the value intact. This does NOT
  ## tokenize the list itself: the Digest challenge parser needs a single
  ## quote-aware positional pass (a `,` inside a quoted value is not a
  ## delimiter), so it is deliberately not expressed in terms of this. (Alt-Svc
  ## has a similar first-`=` idiom but a stricter empty-key guard, so it keeps
  ## its own split.)
  let eq = part.find('=')
  if eq < 0: (part, "", false)
  else: (part[0 ..< eq], part[eq + 1 .. ^1], true)

proc del*(h: var Headers, name: string) =
  ## Remove all fields matching `name` (case-insensitive).
  var i = 0
  while i < h.fields.len:
    if cmpIgnoreCase(h.fields[i][0], name) == 0:
      h.fields.delete(i)
    else:
      inc i

proc contains*(h: Headers, name: string): bool =
  for (k, _) in h.fields:
    if cmpIgnoreCase(k, name) == 0:
      return true
  false

proc get*(h: Headers, name: string, default = ""): string =
  ## First value for `name`, or `default` if absent.
  for (k, v) in h.fields:
    if cmpIgnoreCase(k, name) == 0:
      return v
  default

proc getAll*(h: Headers, name: string): seq[string] =
  ## Every value for `name`, in order (a field may appear more than once, e.g.
  ## multiple `WWW-Authenticate` challenges).
  for (k, v) in h.fields:
    if cmpIgnoreCase(k, name) == 0:
      result.add v

proc `[]`*(h: Headers, name: string): string =
  ## First value for `name`; raises KeyError if absent.
  for (k, v) in h.fields:
    if cmpIgnoreCase(k, name) == 0:
      return v
  raise newException(KeyError, "no such header: " & name)

iterator pairs*(h: Headers): (string, string) =
  for kv in h.fields:
    yield kv

proc merge*(base: Headers, overrides: Headers): Headers =
  ## Copy `base`, then apply `overrides` with replace semantics: a name in
  ## `overrides` replaces every field of that name in `base`. One that occurs
  ## several times in `overrides` keeps all its values, except `Host` and
  ## `Content-Length`: a second one of those makes the message ambiguous (RFC 9112
  ## 3.2, 6.3), so the last counts.
  result = base
  for i, (k, v) in overrides.fields:
    var repeated = false
    if cmpIgnoreCase(k, "host") != 0 and cmpIgnoreCase(k, "content-length") != 0:
      for j in 0 ..< i:
        if cmpIgnoreCase(overrides.fields[j][0], k) == 0:
          repeated = true
          break
    if repeated: result.add(k, v)
    else: result[k] = v

const connectionFields* = ["connection", "keep-alive", "proxy-connection",
                           "transfer-encoding", "upgrade"]
  ## The fields of one HTTP/1.1 connection, which h2 and h3 forbid (RFC 9113 8.2.2, RFC
  ## 9114 4.2).

proc nominated*(h: Headers): seq[string] =
  ## The fields, in lower case, that a `Connection` header makes fields of the connection as
  ## well.
  for value in h.getAll("connection"):
    for option in value.split(','):
      let name = option.strip(chars = blanks).toLowerAscii
      if name.len > 0: result.add name

const forbiddenTrailerNames* = ["connection", "content-length", "host", "keep-alive",
                                "proxy-authorization", "proxy-connection", "te", "trailer",
                                "transfer-encoding", "upgrade"]
  ## Field names that must never appear in a trailer section: framing and routing
  ## fields, and `Trailer` itself (RFC 9110 6.5.1). A trailer is processed after the
  ## message body, so a framing or routing field there is at best ignored and at worst
  ## a request-smuggling vector. The single place this set lives: h1 (`finalChunk` and
  ## the `Trailer:` advertisement), h2 (`h2TrailerList`) and h3 all filter through
  ## `isForbiddenTrailer`, so the protocols cannot drift apart (#296).

proc isForbiddenTrailer*(name: string): bool =
  ## Whether `name` must be dropped from a trailer section: an empty name, a
  ## pseudo-header (which may only appear in a header section), or one of
  ## `forbiddenTrailerNames`. Case-insensitive.
  let lower = name.toLowerAscii
  if lower.len == 0: return true
  if lower[0] == ':': return true
  lower in forbiddenTrailerNames
