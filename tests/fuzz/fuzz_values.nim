## Fuzz target: the values of single header fields that navi acts on. The first byte picks
## the format, the rest is the value.
import std/[options, strutils, times]
from std/unicode import Rune, `$`
import checksums/[md5, sha2]
import navi/core/[altsvc, charset, codings, digest, headers, httpdate, url]
include ./fuzzlib

proc checkAltSvc(value: string) =
  let a = parseAltSvc(value)
  if a.h3: doAssert a.endpoint.port in 1 .. 65535, "port " & $a.endpoint.port
  if a.maxAge in 1 .. 5: return                  # may be over before the end of this
  let cache = newAltSvcCache()
  let known = AltSvcEndpoint(host: "alt.test", port: 8443)
  cache.record("https", "Origin.test", 443, "h3=\"alt.test:8443\"")
  doAssert cache.h3Endpoint("https", "origin.test", 443) == some(known)
  cache.markBroken("https", "origin.test", 443, known)
  cache.record("https", "origin.test", 443, value)
  let now = cache.h3Advertised("https", "origin.test", 443)
  if value.len > 0:                              # an empty one says nothing
    doAssert now.isSome == (a.h3 and not a.clear and a.maxAge > 0), "recorded " & value.escape
  if now.isSome:
    doAssert now.get.host.len > 0 and now.get.host == now.get.host.toLowerAscii
    let usable = cache.h3Endpoint("https", "origin.test", 443)
    doAssert usable.isSome == (now.get != known), "the same endpoint is usable again"
    cache.markWorking("https", "origin.test", 443, now.get)
    doAssert cache.h3Endpoint("https", "origin.test", 443) == now
  doAssert cache.h3Endpoint("https", "other.test", 443).isNone
  cache.recordFrom(parseUrl("http://other.test:443/"), value)
  doAssert cache.h3Advertised("https", "other.test", 443).isNone, "learned in the clear"
  if a.h3:
    let host = a.endpoint.host
    doAssert host & "\"" in value or host & ":" in value or host & "]" in value, host.escape

proc params(answer: string): seq[(string, string)] =
  ## The parameters of an `Authorization: Digest`, read strictly by RFC 7616 3.4.
  const scheme = "Digest "
  doAssert answer.startsWith(scheme)
  var i = scheme.len
  while true:
    let start = i
    while i < answer.len and answer[i] in Letters + Digits: inc i
    let name = answer[start ..< i]
    doAssert name.len > 0 and i < answer.len and answer[i] == '=', "no parameter at " & $i
    inc i
    var value = ""
    if i < answer.len and answer[i] == '"':
      inc i
      while answer[i] != '"':                    # (past the end is a Defect)
        if answer[i] == '\\': inc i
        value.add answer[i]
        inc i
      inc i
    else:
      while i < answer.len and answer[i] != ',':
        doAssert answer[i] in Letters + Digits + {'-'}, "not a token: " & answer.escape
        value.add answer[i]
        inc i
    result.add (name, value)
    if i == answer.len: return
    doAssert answer.continuesWith(", ", i), "junk after " & name & ": " & answer.escape
    i += 2

proc checkDigest(cur: var Cursor) =
  let (user, pass, uri) = (cur.nextPart, cur.nextPart, cur.nextPart)
  var offers: seq[string]
  while not cur.done: offers.add cur.nextPart
  let ch = bestChallenge(offers)
  if ch.isNone: return
  let answer = digestAuthHeader(user, pass, "GET", uri, ch.get, cnonce = "c")
  doAssert answer.len > 0, "a challenge was picked that cannot be answered"
  doAssert not hasCtlChars(answer), "the answer would split the request"
  proc clean(s: string): string = s.multiReplace(("\r", ""), ("\n", ""), ("\0", ""))
  var seen: seq[string]
  for (name, value) in answer.params:
    doAssert name notin seen, name & " twice"
    seen.add name
    case name
    of "username": doAssert value == user.clean
    of "uri": doAssert value == uri.clean
    of "realm": doAssert value == ch.get.realm.clean
    of "nonce": doAssert value == ch.get.nonce.clean
    of "opaque": doAssert value == ch.get.opaque.clean
    of "cnonce": doAssert value == "c"
    of "nc": doAssert value == "00000001"
    of "qop": doAssert value == "auth"
    of "algorithm": doAssert value == ch.get.algorithm
    of "response":
      doAssert value.len in [32, 64] and value.allCharsInSet(HexDigits)
    else: doAssert false, "parameter " & name
  # RFC 7616 3.4.1, from the parts as they were given.
  var offeredAuth = false
  proc h(s: string): string =
    if "sha-256" in ch.get.algorithm.toLowerAscii:
      var d = initSha_256(); d.update(s); $d.digest()
    else: $toMD5(s)
  for q in ch.get.qop.split(','):
    offeredAuth = offeredAuth or q.strip.toLowerAscii == "auth"
  doAssert offeredAuth == ("qop" in seen), "qop"
  var a1 = h(user & ":" & ch.get.realm & ":" & pass)
  if ch.get.algorithm.toLowerAscii.endsWith("-sess"): a1 = h(a1 & ":" & ch.get.nonce & ":c")
  let a2 = h("GET:" & uri)
  let want = if offeredAuth: h(a1 & ":" & ch.get.nonce & ":00000001:c:auth:" & a2)
             else: h(a1 & ":" & ch.get.nonce & ":" & a2)
  doAssert "response=\"" & want & "\"" in answer, "the wrong answer"
  if ch.get.algorithm.toLowerAscii in ["", "md5"] and offers.len > 0:
    let md5First = bestChallenge(offers & @["Digest realm=\"z\", nonce=\"z\", algorithm=SHA-256"])
    doAssert md5First.get.algorithm.toLowerAscii.startsWith("sha-256"), "MD5 before SHA-256"
  for name in ["username", "realm", "nonce", "uri", "response"]: doAssert name in seen

proc checkDate(value: string) =
  let t = parseHttpDate(value)
  if t.isNone: return
  let d = t.get.utc
  doAssert d.year in 1601 .. 10000, "year " & $d.year
  if ":60" notin value:                          # a leap second may end up in the next day
    var numbers: seq[string]
    for token in value.split({'\0' .. '\xFF'} - Digits): numbers.add token
    doAssert $d.monthday in numbers or "0" & $d.monthday in numbers, value.escape & " has no " &
      $d.monthday
  if d.year < 10000:                             # a leap second at the end of 9999
    let printed = d.format("ddd, dd MMM yyyy HH:mm:ss") & " GMT"
    doAssert parseHttpDate(printed) == t, "read " & value.escape & " as " & printed

proc checkText(cur: var Cursor) =
  let contentType = cur.nextPart
  let body = cur.data.substr(cur.pos)
  let text = decodeText(body, contentType)
  doAssert text.len <= 3 * body.len, "grew from " & $body.len & " to " & $text.len
  # An unknown label leaves the body as it is.
  if text != body: doAssert strictUtf8(text), "invalid UTF-8 from " & contentType.escape
  doAssert strictUtf8(decodeText(body, ""))
  if strictUtf8(body) and not body.startsWith("\xEF\xBB\xBF"):
    doAssert decodeText(body, "text/plain") == body, "valid UTF-8 was changed"
  var big, little, plain = ""
  for c in body.substr(0, 255):
    big.add '\0' & c
    little.add c & '\0'
    plain.add $Rune(c)
  doAssert decodeText(big, "text/plain; charset=utf-16be") == plain
  doAssert decodeText(little, "text/plain; charset=utf-16le") == plain

proc checkSeconds(value: string) =
  let n = parseSeconds(value)
  doAssert n in -1 .. int(high(int32))
  doAssert (n >= 0) == (value.len > 0 and value.allCharsInSet(Digits))
  if value.len in 1 .. 9 and n >= 0: doAssert n == parseInt(value)
  if n >= 0:
    let digits = value.strip(trailing = false, chars = {'0'})
    if digits.len > 10: doAssert n == int(high(int32)), "a large number became " & $n
  let (k, v, has) = splitParam(value)
  doAssert (if has: k & "=" & v else: k) == value and '=' notin k

proc checkCodings(value: string) =
  let codings = try: codingsToUndo(value)
                except ValueError: return
  doAssert codings.len <= 5
  for c in codings: doAssert c in ["gzip", "x-gzip", "deflate", "br", "zstd"]

fuzzMain:
  var cur = Cursor(data: input)
  let format = cur.nextByte mod 6
  let value = input.substr(1)
  case format
  of 0: checkAltSvc(value)
  of 1: checkDigest(cur)
  of 2: checkDate(value)
  of 3: checkText(cur)
  of 4: checkSeconds(value)
  else: checkCodings(value)
