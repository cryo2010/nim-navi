## What navi accepts as a URL, and what of it goes on the wire.
import unittest
import std/strutils
import navi/core/url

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
    for host in ["[::1", "::1]", "[::1]x", "[::1]]", "h[::1]", "[[::1]]", "a]b[c", "::1"]:
      checkpoint host
      expect ValueError: discard parseUrl("http://" & host & "/")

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
    for url in ["/x", "x/y", "//h/x", "?q", ""]:
      check url.refused
      check not url.refused(relativeOk = true)

  test "a WebSocket URL should be ws, wss, http or https":
    for url in ["ws://h", "WSS://h", "http://h", "https://h"]:
      check parseWsUrl(url).scheme.toLowerAscii in ["http", "https"]
    for url in ["ftp://h", "/chat", "h/chat", "wsss://h", "ws:chat"]:
      expect UrlError: discard parseWsUrl(url)
