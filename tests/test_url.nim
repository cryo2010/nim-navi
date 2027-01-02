## What navi accepts as a URL, and what of it goes on the wire.
import unittest
import std/strutils
import navi/core/[cookies, h2glue, headers, request, response, url]
import navi/proto/ws

suite "a URL's host and port":
  test "a port that is not 1 to 5 digits in range should be refused":
    # `parseUri` made the port 7300 of the first two, and `parseInt` of the next two.
    for port in ["73:00", "73:00:", "+7300", "7_300", "-1", "80x", " 80", "0", "65536",
                 "99999", "080000", "99999999999999999999"]:
      checkpoint port
      expect ValueError: discard parseUrl("http://h:" & port & "/x")
      expect ValueError: discard parseUrl("http://[::1]:" & port)
      expect ValueError: discard parseUrl("http://good.test/").resolve("//h:" & port & "/x")
      expect ValueError: discard join("", "http://u:p@h:" & port & "/x")

  test "a legal port, or an empty one, should be accepted":
    check parseUrl("http://h:7300/x:1:2?a:b").port == 7300
    check parseUrl("http://user:pa:ss@h:1#a:b").port == 1
    check parseUrl("http://[::1]:65535").port == 65535
    check parseUrl("http://h:/x").port == 80
    check parseUrl("https://[::1]:/x").port == 443

  test "brackets should only be accepted around an address":
    for host in ["[::1", "::1]", "[::1]x", "[::1]]", "h[::1]", "[[::1]]", "a]b[c", "::1",
                 "[good.test]", "[127.0.0.1]", "[evil.com:80]", "[]", "[::1%]", "[::1%a/b]", "[1::2::3]",
                 "[fe80::1%en0]", "[fe80::1%25en0]",
                 "[1:2:3:4:5:6:7]", "[1:2:3:4:5:6:7:8:9]", "[1:2:3:4:5:6:7::8]", "[12345::]",
                 "[::g]", "[:1::2]", "[1:]", "[::1.2.3]", "[::1.2.3.256]", "[1.2.3.4::]",
                 "[::ffff:00.2.3.4]", "[::1.2.3.04]",
                 "u[x@h.test", "u:p]@h.test", "[::1]@h.test"]:
      checkpoint host
      expect UrlError: discard parseUrl("http://" & host & "/")
    for host in ["::", "::1", "1::", "1:2:3:4:5:6:7:8", "1:2:3::5:6:7:8", "2001:DB8::a", "::ffff:1.2.3.4",
                 "1:2:3:4:5:6:1.2.3.4", "::0.0.0.0"]:
      checkpoint host
      let u = parseUrl("http://[" & host & "]:81/")
      u.requireHttp()
      check u.authority == "[" & host & "]:81"

suite "the schemes navi speaks":
  proc refused(url: string, relativeOk = false): bool =
    try: parseUrl(url).requireHttp(relativeOk)
    except UrlError: result = true

  test "http and https should be accepted in any case":
    for url in ["http://h", "https://h/x", "HTTP://h", "hTTps://[::1]:1/"]:
      check not url.refused

  test "any other scheme should be refused":
    for url in ["ws://h", "wss://h", "ftp://h", "file:///x", "mailto:a@h", "localhost:80/x",
                "httpss://h", "http:x"]:
      check url.refused
      check url.refused(relativeOk = true)

  test "a URL without a scheme should pass only where something can still complete it":
    check $parseUrl("//h.test:8/x?q") == "//h.test:8/x?q"        # not "h.test:8/x?q" (#615)
    for url in ["/x", "x/y", "//h/x", "?q", ""]:
      check url.refused
      check not url.refused(relativeOk = true)

  test "a WebSocket URL should be ws, wss, http or https":
    for url in ["ws://h", "WSS://h", "http://h", "https://h"]:
      check parseWsUrl(url).scheme.toLowerAscii in ["http", "https"]
    for url in ["ftp://h", "/chat", "h/chat", "wsss://h", "ws:chat"]:
      expect UrlError: discard parseWsUrl(url)

suite "the form in which a URL is sent":
  const raw = "/a b/\xc3\xa9\x01\x7f/%7e%zz?q=x y&\t=\xff"
  const sent = "/a%20b/%C3%A9%01%7F/%7e%zz?q=x%20y&%09=%FF"

  test "what a request target cannot carry should be escaped, once":
    let u = parseUrl("http://h.test" & raw)
    check u.requestTarget == sent
    check u.path == "/a%20b/%C3%A9%01%7F/%7e%zz"
    check u.absoluteTarget == "http://h.test" & sent
    check $u == "http://h.test" & sent
    check parseUrl($u).requestTarget == sent
    check u.resolve(raw).requestTarget == sent
    check h2HeaderList(Request(verb: GET, url: u)).contains((":path", sent))
    check h2ConnectHeaderList(u, "websocket", initHeaders()).contains((":path", sent))
    check ("GET " & sent & " HTTP/1.1\r\n") in upgradeRequest(u, "key", initHeaders())

  test "a joined or resolved target should be escaped once, after its dots are worked in":
    let base = join("http://h.test/v 1?k=a b", "x y/z%20?q=c d")
    check $base == "http://h.test/v%201/x%20y/z%20?k=a%20b&q=c%20d"
    check join("", $base).requestTarget == base.requestTarget
    for (location, target) in {"../a b/./c%20d": "/v%201/a%20b/c%20d", "/x/../../e f?g h": "/e%20f?g%20h",
                               "%2e%2e/i j": "/v%201/x%20y/%2e%2e/i%20j"}:
      let next = base.resolve(location)
      check next.requestTarget == target
      check next.resolve($next).requestTarget == target
      check next.absoluteTarget == "http://h.test" & target

  test "everything else should be sent as given":
    let odd = "/a\"b<c>d{}|\\^`'%?q=\"<>#"          # what curl sends as well
    check parseUrl("http://h.test" & odd).requestTarget == odd[0 .. ^2]

  test "a line break or a NUL should be refused rather than escaped":
    for bad in ["\r", "\n", "\0"]:
      for target in ["/a" & bad & "b", "/?q=" & bad]:
        expect ValueError:
          validateRequest(Request(url: parseUrl("http://h.test" & target)))

  test "a cookie should match the path that is sent, in either spelling":
    let jar = newCookieJar()
    storeCookies(jar, parseUrl("http://h.test/a b/x"),
                 Response(headers: initHeaders({"set-cookie": "k=v"})))
    for path in ["/a b/y", "/a%20b/y"]:
      var req = Request(url: parseUrl("http://h.test" & path), headers: initHeaders())
      applyCookies(jar, req)
      check req.headers.get("cookie") == "k=v"

  test "a host that is not one should be refused, also without a scheme":
    for host in ["a b", "a\tb", "a\x7f", "a\r\nX: y", "a\"b", "<a>", "a^b", "a|b", "%65vil.test",
                 "evil.test\\.good.test", "evil.test\\@good.test", "u:p\\@good.test", "[a b]"]:
      checkpoint host
      for scheme in ["http:", "https:", ""]:
        expect UrlError: parseUrl(scheme & "//" & host & "/").requireHttp(relativeOk = true)
      expect UrlError: discard parseWsUrl("ws://" & host & "/")
    for host in ["caf\xc3\xa9.test", "a_b.test", "[fe80::1]", "u:p%40x@h.test", "u:p@x@h.test"]:
      checkpoint host
      parseUrl("http://" & host & "/").requireHttp()

  test "a user name or password should not carry a control character that splits a line":
    for part in ["u\r\n", "u:p\r", "u:\n", "u\0", "u\r\nX: y:p", "u:p\r\nX: y",
                 "u\r\n@", "u:p\n@x"]:
      checkpoint part.escape
      expect UrlError: parseUrl("http://" & part & "@h.test/").requireHttp()

  test "a host that a middleware has set should be one as well":
    for host in ["evil.test/.api.test", "evil.test?.api.test", "evil.test#.api.test", "evil.test:80",
                 "[good.test]", "a]b", "[::1", "::1]:80", "fe80::1%en0"]:
      checkpoint host
      var u = parseUrl("http://api.test/x")
      u.raw.hostname = host
      expect UrlError: validateRequest(Request(url: u))
    for host in ["::1", "[::1]", "fe80::1", "b.test"]:
      var u = parseUrl("http://api.test/x")
      u.raw.hostname = host
      validateRequest(Request(url: u))
