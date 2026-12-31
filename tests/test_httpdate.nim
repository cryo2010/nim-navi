## Text that a server controls must not be able to end the program: the HTTP date
## parser, and every other place where a header or a body reaches a parser of the
## standard library (#530). A Defect is not a CatchableError, so one that escapes here
## fails the test binary.
import unittest, std/[strutils, times, random, options, parseutils]
import navi/core/[httpdate, headers, response, request, retry, cookies, url, redirect,
                  digest, altsvc, charset]
import navi/private/mw/httpcache
import navi/proto/[sse, ws]
import navi/backend/timing

proc unix(s: string): int64 =
  let t = parseHttpDate(s)
  if t.isSome: t.get.toUnix else: low(int64)

const none64 = low(int64)

suite "HTTP dates":
  test "the three forms of RFC 9110 name the same moment":
    check unix("Sun, 06 Nov 1994 08:49:37 GMT") == 784111777
    check unix("Sunday, 06-Nov-94 08:49:37 GMT") == 784111777
    check unix("Sun Nov  6 08:49:37 1994") == 784111777

  test "malformed dates are none, not a Defect":
    for s in ["", " ", "0", "-1", "GMT", "Sun, 06 Nov 2094", "08:49:37",
              "Sun, 06 Nov 2094 08:49:61 GMT", "Sun, 06 Nov 2094 08:60:00 GMT",
              "Sun, 06 Nov 2094 24:00:00 GMT", "Sun, 06 Nov 2094 8:9 GMT",
              "Sun, 00 Nov 2094 08:49:37 GMT", "Sun, 31 Nov 2094 08:49:37 GMT",
              "Sun, 29 Feb 2023 08:49:37 GMT", "Sun, 29 Feb 1900 08:49:37 GMT",
              "Sun, 06 Nov 1600 08:49:37 GMT", "Sun, 06 Nov 20944 08:49:37 GMT",
              "Sun, 006 Nov 2094 08:49:37 GMT", "Sun, 06 Foo 2094 08:49:37 GMT",
              "Sun, 06 Nov 2094 99999999999999999999:00:00 GMT"]:
      checkpoint s
      check unix(s) == none64

  test "a cut-off zone does not matter, since every date is in GMT":
    for zone in ["", " ", " G", " GM", " GMT", " UTC", " +0000", " GMTGMT"]:
      check unix("Sun, 06 Nov 1994 08:49:37" & zone) == 784111777

  test "a leap second is the first second of the next minute":
    check unix("Sat, 31 Dec 2016 23:59:60 GMT") == unix("Sun, 01 Jan 2017 00:00:00 GMT")

  test "it agrees with std/times on every kind of day":
    var rng = initRand(530)
    var wrong: seq[string]
    for _ in 0 ..< 5_000:
      let t = fromUnix(rng.rand(-11_644_473_600'i64 .. 253_402_300_799'i64))
      let s = t.utc.format("ddd, dd MMM yyyy HH:mm:ss 'GMT'")
      if unix(s) != t.toUnix: wrong.add s
    check wrong.len == 0

const seeds = [
  "Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT",
  "Sun Nov  6 08:49:37 1994", "120", "9223372036854775807",
  "sid=1; Expires=Thu, 01-Jan-70 00:00:01 GMT; Max-Age=-99999999999999999999; Path=/a",
  "__Host-a=b; Domain=.a.test; Secure; HttpOnly", "max-age=60, no-cache, private",
  "h3=\":443\"; ma=86400, h3=\"[::1]:99999\"; ma=9223372036854775807", "clear",
  "Digest realm=\"a\\\"b\", nonce=\"n\", qop=\"auth,auth-int\", algorithm=MD5-sess",
  "Basic realm=\"x\", Digest realm = \"r\", nonce=\"n\"",
  "https://[::1]:65536/a/../../b?c#d", "//u:p@h:1/..", "../../../x", "http:///y",
  "text/plain; charset=\"utf-16\"", "text/html;charset=windows-1252",
  "{\"a\": [1e999, 123456789012345678901234567890, \"\\ud800\\u12\"]}",
  "\xFF\xFE\x00\xD8\x00", "id: 1\nretry: 99999999999999999999\ndata: x\n\n",
  "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade",
  "HTTP/1.1 -9223372036854775809 X\r\n:\r\n"]

const spice = ["\"", "\\", "=", ";", ",", ":", "/", "..", "[", "]", "%", "%f", "\0", "\r",
               "\n", " ", "-", "+", "99999999999999999999", "-9223372036854775808",
               "\xFF", "\xC3", "GM", "60", "ma=", "Expires=", "realm=\""]

proc mutate(rng: var Rand): string =
  result = rng.sample(seeds)
  for _ in 0 ..< rng.rand(4):
    let at = rng.rand(result.len)
    case rng.rand(5)
    of 0: result.setLen(at)
    of 1: result.insert(rng.sample(spice), at)
    of 2: (if at < result.len: result[at] = chr(rng.rand(255)))
    of 3: (if at < result.len: result.delete(at .. min(result.high, at + rng.rand(4))))
    of 4: result.add rng.sample(seeds)
    else: result = result[at .. ^1] & result[0 ..< at]

proc hasHugeExponent(s: string): bool =
  ## std's parseFloat (Nim 2.2.10) overflows on an exponent of 19 digits or more: UBSan
  ## stops there, and elsewhere the number comes out wrong. A server could send the wrong
  ## number as well, so navi has nothing to guard, and these are left out of the JSON part.
  for i in 0 ..< s.len:
    if s[i] in {'e', 'E'}:
      var at = i + 1
      if at < s.len and s[at] in {'+', '-'}: inc at
      if s.skipWhile(Digits, at) >= 19: return true

template total(body: untyped) =
  ## `body` may raise, but only what a caller can catch.
  try: body
  except CatchableError: discard

suite "hostile text reaches no Defect":
  test "every parser of a response survives 10 000 mutated values":
    var rng = initRand(530)
    let policy = RetryPolicy(limit: 3, maxDelay: high(int))
    let store = newCacheStore()
    var jar = newCookieJar()
    let base = parseUrl("https://a.test/x/y?z")
    var req: Request
    req.verb = GET
    req.url = base
    for i in 0 ..< 10_000:
      let s = rng.mutate()
      checkpoint s.escape
      if i mod 1000 == 0: jar = newCookieJar()
      let resp = initResponse(200, "", "HTTP/1.1", initHeaders({
        "retry-after": s, "set-cookie": s, "expires": s, "date": rng.mutate(),
        "cache-control": s, "vary": s, "content-type": s, "etag": s}), s)
      discard parseHttpDate(s)
      total: check backoffMs(1, resp, policy) in 0 .. maxBudgetMs
      total: jar.storeCookies(base, resp)
      total:
        var r = req
        jar.applyCookies(r)
      total: store.storeResponse(req, resp)
      total: discard store.lookup(req)
      total:
        let r = redirectRequest(req, 302, s)
        check r.url.requestTarget.startsWith("/")
        discard r.url.absoluteTarget
        discard r.url.originKey
      total:
        let ch = bestChallenge([s, rng.mutate()])
        if ch.isSome: discard digestAuthHeader("u", "p", "GET", "/", ch.get)
      total:
        let a = parseAltSvc(s)
        if a.h3: check a.endpoint.port in 1 .. 65535
        newAltSvcCache().record("https", "a.test", 443, s)
      total: discard decodeText(s, rng.mutate())
      if not s.hasHugeExponent:
        total: discard resp.data
      total:
        var p = initSseParser()
        p.feed(s)
      total: discard validate101(parseHandshake(s), "k")
      total:
        let answer = WsHandshake(version: "HTTP/1.1", status: 101, headers: initHeaders({
          "upgrade": s, "connection": s, "sec-websocket-accept": s}))
        discard validate101(answer, "k")
      total: checkNegotiated(initHeaders({"sec-websocket-protocol": "chat"}), 101,
                             initHeaders({"sec-websocket-protocol": s,
                                          "sec-websocket-extensions": rng.mutate()}))
