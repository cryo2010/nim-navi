## HTTP/2 request header mapping (core/h2glue): which caller headers cross to h2.

import unittest
import navi/core/[h2glue, headers, request, url]
import navi/proto/h2/hpack
from navi/proto/ws import wsExtraFields

proc value(list: seq[HeaderPair], name: string): string =
  for (k, v) in list:
    if k == name: return v
  ""

proc has(list: seq[HeaderPair], name: string): bool =
  for (k, _) in list:
    if k == name: return true
  false

proc post(): Request =
  result = Request(verb: POST, url: parseUrl("https://example.com/upload"))
  result.headers = initHeaders()

suite "h2 request header mapping":
  test "pseudo-headers should come first and Host should become :authority":
    var req = post()
    req.headers["Host"] = "ignored.test"
    req.headers["X-Trace"] = "abc"
    let list = h2HeaderList(req)
    check list[0][0] == ":method"
    check list.value(":authority") == "example.com"
    check not list.has("host")
    check list.value("x-trace") == "abc"

  test ":authority should bracket an IPv6 literal and omit only the default port":
    var req = post()
    for (url, want) in {"https://[2001:db8::1]/": "[2001:db8::1]",
                        "https://[2001:db8::1]:8443/": "[2001:db8::1]:8443",
                        "https://example.com:443/": "example.com",
                        "http://example.com:443/": "example.com:443"}:
      req.url = parseUrl(url)
      check h2HeaderList(req).value(":authority") == want
      check h2ConnectHeaderList(req.url, "websocket", initHeaders())
        .value(":authority") == want

  test "a value should lose the blanks at its ends, in every list for h2 and h3 (#643)":
    # RFC 9113 8.2.1 and RFC 9114 4.2: with them the whole message is malformed.
    let fields = {"X-A": "a ", "X-B": " \ta b\t", "X-C": " ", "Authorization": "Bearer "}
    var req = post()
    req.headers = fields.initHeaders
    for list in [h2HeaderList(req), h3HeaderList(req), wsExtraFields(req.headers),
                 h2ConnectHeaderList(req.url, "websocket", req.headers),
                 h2TrailerList(fields[0 .. 2].initHeaders)]:
      check list.value("x-a") == "a" and list.value("x-b") == "a b"
      check list.has("x-c") and list.value("x-c") == ""
    check h2HeaderList(req).value("authorization") == "Bearer"

  test "a caller-supplied Content-Length should be dropped on a streamed upload (#294)":
    # The DATA frames are produced chunk by chunk, so the caller's length cannot be
    # trusted; forwarding it makes the message malformed when it disagrees with the
    # bytes sent (RFC 9113 8.1.2.6). h3 and h1 strip it on their streamed paths too.
    var req = post()
    req.headers["Content-Length"] = "5"
    req.bodyStream = proc(): string = ""
    req.hasStreamedBody = true
    check not h2HeaderList(req).has("content-length")

  test "an async producer (hasStreamedBody, no bodyStream) should also drop it (#294)":
    var req = post()
    req.headers["Content-Length"] = "5"
    req.hasStreamedBody = true
    check not h2HeaderList(req).has("content-length")

  test "an expect-gated request must never carry Expect over h2 (#392)":
    # `expectContinueMs` is an HTTP/1.1 knob: the header is added to a local copy of
    # the request inside the h1 send path, so `req` itself never carries it and the
    # h2 (and h3) field lists, built from `req`, cannot pick it up. h2 has flow
    # control, which makes the expectation pointless there.
    var req = post()
    req.expectContinueMs = 5000
    req.bodyStream = proc(): string = ""
    req.hasStreamedBody = true
    check not h2HeaderList(req).has("expect")

  test "a buffered body should be sent with its real length over h2 and h3 (#517)":
    for value in ["", "5", "3", "30"]:
      checkpoint value
      var req = post()
      req.body = "hello"
      if value.len > 0: req.headers["Content-Length"] = value
      check h2HeaderList(req).value("content-length") == "5"
      check h3HeaderList(req).value("content-length") == "5"
    var get = Request(verb: GET, url: parseUrl("https://example.com/"))
    get.headers["Content-Length"] = "30"
    check not h2HeaderList(get).has("content-length")
    check not h3HeaderList(get).has("content-length")

  test "h3 should get the same regular fields as h2":
    var req = post()
    for (k, v) in {"Host": "x", "Connection": "x-hop", "X-Hop": "1", "Transfer-Encoding": "gzip",
                   "TE": "gzip", "X-Trace": "abc"}: req.headers.add(k, v)
    check h3HeaderList(req) == @{"x-trace": "abc", "content-length": "0"}
    check h2HeaderList(req)[4 .. ^1] == h3HeaderList(req)
