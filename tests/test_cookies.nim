## Cookie jar expiry unit tests (Max-Age and Expires).
import unittest
import std/[options, strutils, os, monotimes, times]
import navi/core/[headers, url, request, response, cookies]
import navi   # the sync entry, for the client-level `cookies` accessor
import ./support

proc setCookieResp(setCookie: string): Response =
  var h = initHeaders()
  h.add("set-cookie", setCookie)
  initResponse(200, "OK", "HTTP/1.1", h, "")

proc replayed(jar: CookieJar, target: string): string =
  var req = Request(url: parseUrl(target), headers: initHeaders())
  applyCookies(jar, req)
  req.headers.get("cookie")

suite "cookie expiry":
  test "a cookie should be stored and replayed when Max-Age is positive":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("a=1; Max-Age=3600"))
    check jar.replayed("http://x.test/") == "a=1"

  test "a huge Max-Age is a long one and nothing worse":
    for age in [$high(int64), $(high(int64) div 1000)]:
      let jar = newCookieJar()
      storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("a=1; Max-Age=" & age))
      check jar.replayed("http://x.test/") == "a=1"

  test "a cookie should not be stored when Max-Age is 0":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("a=1; Max-Age=0"))
    check jar.replayed("http://x.test/") == ""

  test "a cookie should not be stored when Expires is in the past":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"),
                 setCookieResp("a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT"))
    check jar.replayed("http://x.test/") == ""

  test "a cookie should be kept when Expires is in the future":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"),
                 setCookieResp("a=1; Expires=Tue, 19 Jan 2038 03:14:07 GMT"))
    check jar.replayed("http://x.test/") == "a=1"

  test "a cookie should honor Max-Age over a past Expires":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"),
      setCookieResp("a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Max-Age=3600"))
    check jar.replayed("http://x.test/") == "a=1"

  test "every common form of a past date deletes the cookie (#536)":
    for attr in ["Expires=Thu, 01-Jan-70 00:00:01 GMT", "Expires=Thu, 1 Jan 1970 00:00:00 GMT",
                 "Expires=Thu, 01 Jan 1970 00:00:00 UTC", "Expires=Thu, 01 Jan 1970 00:00:00 +0000",
                 "Expires=Thu, 01 Jan 1970 00:00:00", "Expires=01 Jan 1970 00:00:00 GMT",
                 "expires = thu, 01 jan 1970 00:00:00 gmt", "Expires=Thu Jan  1 00:00:00 1970",
                 "Expires=Thursday, 01-Jan-70 00:00:00 GMT", "Expires=1970 1 January 0:0:0",
                 "Max-Age=-1", "Max-Age = 0", "Max-Age=-99999999999999999999999999"]:
      checkpoint attr
      let jar = newCookieJar()
      storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("sid=1; Path=/"))
      storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("sid=gone; Path=/; " & attr))
      check jar.len == 0

  test "an unusable Expires or Max-Age is ignored (#536)":
    for attr in ["Expires=0", "Expires=never", "Expires=", "Max-Age=", "Max-Age=-",
                 "Max-Age=+0", "Max-Age=0x0", "Max-Age=1.5"]:
      checkpoint attr
      let jar = newCookieJar()
      storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("sid=1; " & attr))
      check jar.len == 1
      for c in jar.items: check c.expires.isNone

  test "a session cookie should be replayed when it has no expiry":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("a=1"))
    check jar.replayed("http://x.test/") == "a=1"

proc stored(setCookie, fromUrl: string): CookieJar =
  result = newCookieJar()
  storeCookies(result, parseUrl(fromUrl), setCookieResp(setCookie))

suite "cookie domain and path matching (RFC 6265)":
  test "a host-only cookie should not be sent to a subdomain (RFC 6265)":
    let jar = stored("a=1", "http://x.test/")
    check jar.replayed("http://x.test/") == "a=1"
    check jar.replayed("http://sub.x.test/") == ""

  test "a Domain cookie should be sent to subdomains (RFC 6265)":
    let jar = stored("a=1; Domain=x.test", "http://x.test/")
    check jar.replayed("http://x.test/") == "a=1"
    check jar.replayed("http://sub.x.test/") == "a=1"

  test "a Set-Cookie should be rejected when its Domain is unrelated (RFC 6265)":
    let jar = stored("a=1; Domain=evil.test", "http://x.test/")
    check jar.replayed("http://x.test/") == ""
    check jar.replayed("http://evil.test/") == ""

  test "a Domain on an IP address must be that address, and is host-only (#535)":
    for (host, domain) in [("127.0.0.1", "0.0.1"), ("127.0.0.1", "1"), ("10.0.0.1", ".0.1"),
                           ("[::1]", "1"), ("0x7f.1", "1"), ("127.0.0.1", "127.0.0.2")]:
      checkpoint host & " " & domain
      check stored("a=1; Domain=" & domain, "http://" & host & "/").len == 0
    let jar = stored("a=1; Domain=127.0.0.1", "http://127.0.0.1/")
    check jar.replayed("http://127.0.0.1/") == "a=1"
    check jar.replayed("http://sub.127.0.0.1/") == ""

  test "a single-label Domain must be the host itself, and is host-only (#535)":
    check stored("a=1; Domain=test", "http://x.test/").len == 0
    check stored("a=1; Domain=.test.", "http://x.test/").len == 0
    let jar = stored("a=1; Domain=localhost", "http://LOCALHOST/")
    check jar.replayed("http://localhost/") == "a=1"
    check jar.replayed("http://sub.localhost/") == ""

  test "a Domain of several labels is taken, public suffix or not":
    let jar = stored("a=1; Domain=b.x.test; Domain=.X.Test", "http://a.b.x.test/")
    check jar.replayed("http://c.x.test/") == "a=1"
    check stored("a=1; Domain=co.test", "http://x.co.test/").replayed("http://y.co.test/") == "a=1"

  test "path-matching should respect '/' boundaries (RFC 6265)":
    let jar = stored("a=1; Path=/foo", "http://x.test/foo")
    check jar.replayed("http://x.test/foo") == "a=1"
    check jar.replayed("http://x.test/foo/bar") == "a=1"
    check jar.replayed("http://x.test/foobar") == ""   # not a boundary match
    check jar.replayed("http://x.test/") == ""

  test "the default-path should be derived from the request path (RFC 6265)":
    let jar = stored("a=1", "http://x.test/dir/page")
    check jar.replayed("http://x.test/dir/other") == "a=1"  # default-path is /dir
    check jar.replayed("http://x.test/") == ""

  test "the cookie jar should parse an asctime Expires date (RFC 6265)":
    # 1994 is in the past, so the cookie is dropped (proves the date parsed;
    # an unparseable date would be kept as a session cookie).
    let jar = stored("a=1; Expires=Sun Nov  6 08:49:37 1994", "http://x.test/")
    check jar.replayed("http://x.test/") == ""

suite "cookie rejection must not evict a stored cookie (#239)":
  # RFC 6265 5.3: a Set-Cookie that must be wholly ignored (a Domain the request
  # host is not within, or a name-prefix violation) must leave the store untouched.
  # A delete (Max-Age<=0 / past Expires), by contrast, correctly evicts.
  proc jarWith(setCookie, fromUrl: string): CookieJar =
    result = stored("session=good", fromUrl)   # seed a stored cookie
    storeCookies(result, parseUrl(fromUrl), setCookieResp(setCookie))

  test "a Set-Cookie with an unrelated Domain must not evict the stored cookie":
    let jar = jarWith("session=x; Domain=other.test", "http://x.test/")
    check jar.replayed("http://x.test/") == "session=good"   # not logged out

  test "a __Host- prefix violation must not evict the matching stored cookie":
    # Seed a valid __Host- cookie, then send a __Host- cookie of the same name that
    # carries a Domain (a prefix violation -> reject). It matches the stored cookie
    # by (name, domain, path), so the old pre-check eviction would drop it.
    let jar = stored("__Host-a=good; Secure; Path=/", "https://x.test/")
    storeCookies(jar, parseUrl("https://x.test/"),
                 setCookieResp("__Host-a=x; Secure; Path=/; Domain=x.test"))
    check jar.replayed("https://x.test/") == "__Host-a=good"

  test "a Max-Age<=0 delete for the same cookie still evicts it":
    let jar = jarWith("session=x; Max-Age=0", "http://x.test/")
    check jar.replayed("http://x.test/") == ""             # expiry deletes as before

  test "a valid replacement still overwrites the stored cookie":
    let jar = jarWith("session=new; Max-Age=3600", "http://x.test/")
    check jar.replayed("http://x.test/") == "session=new"

suite "cookie replay ordering (RFC 6265 5.4)":
  test "cookies with longer paths should be sent before shorter ones":
    # Store shortest-path first so insertion order is the opposite of the wanted
    # output; only path-length sorting can produce the expected order.
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("a=1; Path=/"))
    storeCookies(jar, parseUrl("http://x.test/foo/bar"),
                 setCookieResp("c=3; Path=/foo/bar"))
    storeCookies(jar, parseUrl("http://x.test/foo"),
                 setCookieResp("b=2; Path=/foo"))
    check jar.replayed("http://x.test/foo/bar/baz") == "c=3; b=2; a=1"

  test "cookies with equal-length paths should keep their creation order":
    # Two distinct names at the same path: the RFC tie-break is creation order,
    # which a stable sort preserves from insertion order.
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("a=1; Path=/"))
    storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("b=2; Path=/"))
    check jar.replayed("http://x.test/") == "a=1; b=2"

suite "cookie name prefixes (RFC 6265bis 5.5)":
  test "a __Secure- cookie should be stored when Secure over https":
    let jar = stored("__Secure-a=1; Secure", "https://x.test/")
    check jar.replayed("https://x.test/") == "__Secure-a=1"

  test "a __Secure- cookie should be rejected without the Secure attribute":
    let jar = stored("__Secure-a=1", "https://x.test/")
    check jar.replayed("https://x.test/") == ""

  test "a __Secure- cookie should be rejected over an insecure origin":
    let jar = stored("__Secure-a=1; Secure", "http://x.test/")
    check jar.replayed("http://x.test/") == ""

  test "a __Host- cookie should be stored when Secure, host-only, Path=/":
    let jar = stored("__Host-a=1; Secure; Path=/", "https://x.test/")
    check jar.replayed("https://x.test/") == "__Host-a=1"

  test "a __Host- cookie should be rejected when it carries a Domain":
    let jar = stored("__Host-a=1; Secure; Path=/; Domain=x.test", "https://x.test/")
    check jar.replayed("https://x.test/") == ""

  test "a __Host- cookie should be rejected when its Path is not /":
    let jar = stored("__Host-a=1; Secure; Path=/foo", "https://x.test/foo")
    check jar.replayed("https://x.test/foo") == ""

  test "a __Host- cookie should be rejected when it does not say Path=/ itself (#644)":
    for path in ["", "; Path", "; Path=", "; Path=x", "; Path=/; Path="]:
      checkpoint path
      check stored("__Host-a=1; Secure" & path, "https://x.test/x").replayed("https://x.test/") == ""

  test "a __Host- cookie should be rejected without the Secure attribute":
    let jar = stored("__Host-a=1; Path=/", "https://x.test/")
    check jar.replayed("https://x.test/") == ""

  test "the prefix match should be case-insensitive":
    let jar = stored("__HOST-a=1; Path=/", "https://x.test/")   # missing Secure
    check jar.replayed("https://x.test/") == ""

proc snapshot(jar: CookieJar): seq[StoredCookie] =
  # Explicit-call helpers keep the jar-level API off the `check`-macro's UFCS path
  # (its expression capture resolves `jar.len` as a field, not the proc).
  for c in items(jar): result.add c

suite "a Secure cookie and an origin without TLS (#537)":
  proc jarWithSecure(attrs = "; Path=/"): CookieJar =
    stored("sid=GOOD; Secure" & attrs, "https://a.x.test/")

  test "it neither replaces nor deletes the cookie":
    for value in ["sid=EVIL; Path=/", "sid=EVIL; Path=/; Secure", "sid=; Path=/; Max-Age=0"]:
      checkpoint value
      let jar = jarWithSecure()
      storeCookies(jar, parseUrl("http://a.x.test/"), setCookieResp(value))
      check jar.replayed("https://a.x.test/") == "sid=GOOD"

  test "it does not set one of that name beside it either":
    for value in ["sid=EVIL; Path=/app", "sid=EVIL; Path=/; Domain=x.test",
                  "sid=EVIL; Path=/; Domain=a.x.test"]:
      checkpoint value
      let jar = jarWithSecure()
      storeCookies(jar, parseUrl("http://a.x.test/"), setCookieResp(value))
      check jar.replayed("https://a.x.test/app") == "sid=GOOD"
    let jar = jarWithSecure("; Path=/; Domain=x.test")
    storeCookies(jar, parseUrl("http://a.x.test/"), setCookieResp("sid=EVIL; Path=/"))
    check jar.replayed("https://a.x.test/") == "sid=GOOD"

  test "it cannot push the cookie out with others":
    let jar = jarWithSecure()
    for i in 0 ..< 200:
      storeCookies(jar, parseUrl("http://a.x.test/"), setCookieResp("c" & $i & "=1"))
    check "sid=GOOD" in jar.replayed("https://a.x.test/")

  test "it still sets a cookie of another name, path or domain":
    let jar = jarWithSecure("; Path=/app")
    storeCookies(jar, parseUrl("http://a.x.test/"), setCookieResp("sid=1; Path=/"))
    storeCookies(jar, parseUrl("http://a.x.test/"), setCookieResp("lang=en; Path=/app"))
    storeCookies(jar, parseUrl("http://b.x.test/"), setCookieResp("sid=2; Path=/app"))
    check jar.replayed("http://a.x.test/app") == "lang=en; sid=1"
    check jar.replayed("http://b.x.test/app") == "sid=2"

  test "one that has expired guards nothing":
    let jar = jarWithSecure("; Path=/; Max-Age=1")
    sleep(1100)
    storeCookies(jar, parseUrl("http://a.x.test/"), setCookieResp("sid=1; Path=/"))
    check jar.replayed("http://a.x.test/") == "sid=1"

  test "a Secure cookie from an origin without TLS is refused":
    check stored("a=1; Secure", "http://x.test/").len == 0

  test "over https the cookie is replaced and deleted as ever":
    let jar = jarWithSecure()
    storeCookies(jar, parseUrl("https://a.x.test/"), setCookieResp("sid=NEW; Path=/"))
    check jar.replayed("https://a.x.test/") == "sid=NEW"
    storeCookies(jar, parseUrl("https://a.x.test/"), setCookieResp("sid=; Path=/; Max-Age=0"))
    check jar.len == 0

proc setCookies(lines: seq[string]): Response =
  var h = initHeaders()
  for line in lines: h.add("set-cookie", line)
  initResponse(200, "OK", "HTTP/1.1", h, "")

suite "cookie jar limits (#532)":
  test "a domain holds 180 cookies, and the least recently used go first":
    let jar = newCookieJar()
    let x = parseUrl("http://x.test/")
    var lines = @["used=1; Path=/used", "old=1; Path=/unused"]
    for i in 0 ..< 178: lines.add "c" & $i & "=" & $i
    storeCookies(jar, x, setCookies(lines))
    check jar.len == 180
    check jar.replayed("http://x.test/used").startsWith("used=1; ")
    storeCookies(jar, x, setCookies(@["new=1"]))
    check jar.len == 180
    check jar.replayed("http://x.test/unused").startsWith("c0=0; ")    # `old` is gone
    check jar.replayed("http://x.test/used").startsWith("used=1; ")

  test "an expired cookie makes room before a live one has to go":
    let jar = newCookieJar()
    let x = parseUrl("http://x.test/")
    var lines = @["first=1"]
    for i in 0 ..< 178: lines.add "c" & $i & "=" & $i
    lines.add "short=1; Max-Age=1"
    storeCookies(jar, x, setCookies(lines))
    sleep(1100)
    storeCookies(jar, x, setCookies(@["new=1"]))
    check jar.len == 180
    check jar.replayed("http://x.test/").startsWith("first=1; ")

  test "one domain's cookies do not push out another's":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://y.test/"), setCookies(@["y=1"]))
    var lines: seq[string]
    for i in 0 ..< 1000: lines.add "c" & $i & "=" & $i
    storeCookies(jar, parseUrl("http://x.test/"), setCookies(lines))
    check jar.len == 181
    check jar.replayed("http://y.test/") == "y=1"
    check jar.replayed("http://x.test/").startsWith("c820=820; ")      # the last 180

  test "the whole jar holds 3000, and the sites with the most give way":
    let jar = newCookieJar()
    var lines: seq[string]
    for i in 0 ..< 180: lines.add "c" & $i & "=" & $i
    for h in 0 ..< 20:
      storeCookies(jar, parseUrl("http://h" & $h & ".test/"), setCookies(lines))
    check jar.len == 3000
    # 20 sites of 180, cut to the same size; the least recently used of each have gone.
    for h in 0 ..< 20:
      check jar.replayed("http://h" & $h & ".test/").count('=') in 149 .. 152

  proc flood(host, attrs: string; perDomain = 180): seq[string] =
    ## As many cookies as `host` may set for itself and each domain above it.
    let labels = host.split('.')
    for d in 0 .. labels.len - 2:
      for i in 0 ..< perDomain:
        result.add "f" & $i & "=" & attrs & "; Domain=" & labels[d .. ^1].join(".")

  let deep = "l.".repeat(18)

  test "no site can push out the cookies of another":
    for (scheme, victim, evil) in [("https", "bank.test", "evil.test"),
                                   ("https", "bank.co.uk", "evil.co.uk"),
                                   ("http", "bank.co.uk", "evil.co.uk")]:
      for attrs in ["", "; Secure"]:
        checkpoint scheme & " " & evil & attrs
        let jar = newCookieJar()
        storeCookies(jar, parseUrl(scheme & "://www." & victim & "/"), setCookies(@["sid=1"]))
        for _ in 0 .. 1:
          storeCookies(jar, parseUrl(scheme & "://" & deep & evil & "/"),
                       setCookies(flood(deep & evil, attrs)))
        check jar.len == (if scheme == "https": 3000 elif attrs.len > 0: 1 else: 3000)
        # (Without a public suffix list, those for "co.uk" are sent along.)
        check jar.replayed(scheme & "://www." & victim & "/").startsWith("sid=1")

  test "no origin without TLS can push out a cookie that was set with it":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("https://x.test/"), setCookies(@["a=1; Secure", "b=1"]))
    for i in 0 ..< 40:                              # as many groups as it likes
      let host = "h" & $i & ".x.test"
      storeCookies(jar, parseUrl("http://" & host & "/"), setCookies(flood(host, "", 90)))
    check jar.len == 3000
    check jar.replayed("https://x.test/").count("a=1; b=1") == 1

  test "a cookie over 4096 bytes is not stored and leaves the old one alone":
    let jar = newCookieJar()
    let x = parseUrl("http://x.test/")
    storeCookies(jar, x, setCookies(@["a=1", "b=" & 'v'.repeat(4095)]))
    check jar.len == 2
    storeCookies(jar, x, setCookies(@["a=" & 'v'.repeat(4096)]))
    check jar.len == 2
    check jar.replayed("http://x.test/").startsWith("a=1; b=v")

  test "a Path attribute over 1024 bytes is ignored":
    let jar = stored("a=1; Path=/" & 'p'.repeat(1024), "http://x.test/")
    check jar.replayed("http://x.test/") == "a=1"

  test "a long request path loses no cookie":
    let dir = "/cb/" & 't'.repeat(1100)
    let jar = stored("a=1", "http://x.test" & dir & "/x")
    check jar.replayed("http://x.test" & dir & "/y") == "a=1"
    check jar.replayed("http://x.test/cb/z") == "a=1"      # the nearest one that is kept
    check jar.replayed("http://x.test/") == ""

  test "the Cookie line stays within 8190 bytes":
    let jar = newCookieJar()
    var lines: seq[string]
    for i in 0 ..< 10: lines.add "c" & $i & "=" & 'v'.repeat(4000)
    lines.add "small=1"
    storeCookies(jar, parseUrl("http://x.test/"), setCookies(lines))
    let sent = jar.replayed("http://x.test/")
    check sent.len in 8_000 .. 8_190 - "Cookie: ".len
    check sent.endsWith("; small=1")                # a small one still fits

  test "a cookie with a control character should be ignored":
    # A server that checks its requests would refuse every later one of this client.
    let jar = newCookieJar()
    let url = parseUrl("http://a.example.com/")
    for bad in ["a=1\x1c; Domain=example.com", "a\x01=1", "a=\x7f", "a=1; Path=/\x0b"]:
      jar.storeCookies(url, Response(headers: initHeaders({"set-cookie": bad})))
      check jar.len == 0
    jar.storeCookies(url, Response(headers: initHeaders({"set-cookie": "a=1\t2"})))
    check jar.len == 1

  test "one response may set, replace and delete the same cookie":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"),
                 setCookies(@["a=1", "b=1", "a=2", "c=1", "c=; Max-Age=0", "d=1; Max-Age=0", "d=2"]))
    check jar.replayed("http://x.test/") == "b=1; a=2; d=2"

  test "storing is about linear in the number of cookies":
    var lines: seq[string]
    for i in 0 ..< 10_000: lines.add "c" & $i & "="
    let resp = setCookies(lines)
    let jar = newCookieJar()
    let start = getMonoTime()
    for _ in 0 ..< 2: storeCookies(jar, parseUrl("http://x.test/"), resp)
    # The scan of the jar for every cookie takes a minute for this many.
    check (getMonoTime() - start).inSeconds < 10
    check jar.len == 180

  test "so it is over http, with many stored Secure cookies of the same names":
    let jar = newCookieJar()
    let labels = (deep & "x.test").split('.')
    let dir = "n=; Path=/" & 'p'.repeat(40)
    for d in 0 .. 16:
      var lines: seq[string]
      for k in 0 ..< 176:
        lines.add dir & toHex(d * 176 + k, 4) & "; Secure; Domain=" & labels[d .. ^1].join(".")
      storeCookies(jar, parseUrl("https://" & deep & "x.test/"), setCookies(lines))
    check jar.len == 17 * 176
    var lines: seq[string]
    for i in 0 ..< 10_000: lines.add dir & "z" & toHex(i, 4)      # none of them is guarded
    let resp = setCookies(lines)
    let start = getMonoTime()
    storeCookies(jar, parseUrl("http://" & deep & "x.test/"), resp)
    # About 0.1 s in a debug build, and up to 1.5 s with sanitizers on a busy CI machine; a
    # comparison of each with each took 7 s in a debug build.
    check (getMonoTime() - start).inMilliseconds < 4000
    check jar.len == 17 * 176 + 4          # the domain already had 176 of its 180

suite "cookie jar inspection (#374)":
  test "len and items should reflect every stored cookie":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://x.test/"), setCookieResp("a=1; Max-Age=3600"))
    storeCookies(jar, parseUrl("https://x.test/"),
                 setCookieResp("b=2; Domain=x.test; Path=/foo; Secure"))
    let n = len(jar)
    check n == 2
    var names: seq[string]
    for c in items(jar): names.add c.name
    check names == @["a", "b"]           # insertion order preserved

  test "items should expose the cookie attributes as a read-only snapshot":
    let snap = snapshot(stored("b=2; Domain=x.test; Path=/foo; Secure", "https://x.test/foo"))
    check snap.len == 1
    let c = snap[0]
    check c.name == "b"
    check c.value == "2"
    check c.domain == "x.test"
    check c.path == "/foo"
    check c.secure
    check not c.hostOnly                  # a Domain attribute was present
    check c.expires.isNone                # a session cookie

  test "a host-only session cookie should report hostOnly with no expiry":
    let snap = snapshot(stored("a=1", "http://x.test/"))
    check snap[0].hostOnly
    check snap[0].expires.isNone

  test "enumeration should NOT prune expired cookies (reports stored state as-is)":
    # A cookie with a positive Max-Age is stored with an absolute expiry; inspection
    # must still surface it (staleness is the caller's to detect via `expires`),
    # unlike `applyCookies`, which drops expired cookies before replay.
    let snap = snapshot(stored("a=1; Max-Age=3600", "http://x.test/"))
    check snap.len == 1
    check snap[0].expires.isSome

  test "$ should dump one cookie per line with key attributes":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("https://x.test/"),
                 setCookieResp("a=1"))
    storeCookies(jar, parseUrl("https://x.test/"),
                 setCookieResp("__Secure-b=2; Secure"))
    let dump = `$`(jar)
    let lines = dump.splitLines()
    check lines.len == 2
    check lines[0] == "a=1; Domain=x.test; Path=/; HostOnly; session"
    check "__Secure-b=2" in lines[1]
    check "; Secure" in lines[1]

  test "client.cookies should snapshot the client's own jar":
    let api = newNavi()
    check cookies(api).len == 0
    storeCookies(api.jar, parseUrl("http://x.test/"), setCookieResp("a=1; Max-Age=3600"))
    storeCookies(api.jar, parseUrl("http://x.test/"), setCookieResp("b=2; Max-Age=3600"))
    let snap = cookies(api)
    check snap.len == 2
    check snap[0].name == "a"
    check snap[1].name == "b"

  test "an extended client should have an independent jar view":
    let api = newNavi()
    storeCookies(api.jar, parseUrl("http://x.test/"), setCookieResp("a=1; Max-Age=3600"))
    let derived = api.extend(initNaviConfig())
    check cookies(api).len == 1
    check cookies(derived).len == 0       # extend gives a fresh jar

  test "a client whose jar is nil should neither keep nor send cookies":
    let api = newNavi()
    api.jar = nil
    let derived = api.extend(initNaviConfig())
    for client in [api, derived]:
      var th: Thread[ServerCtx]
      var port: int
      startCookies(th, port)
      discard client.get("http://127.0.0.1:" & $port & "/")          # receives Set-Cookie
      check client.get("http://127.0.0.1:" & $port & "/page").body == ""
      joinThread(th)
      check cookies(client).len == 0
      check client.jar.len == 0
      check $client.jar == ""
