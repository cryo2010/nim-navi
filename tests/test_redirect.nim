## Redirect request rewriting: method changes and credential stripping.
import unittest
import std/strutils            # `in` on the rejection message
import navi/core/[headers, url, request, redirect, sinkgate]

proc req(verb: HttpVerb, target: string): Request =
  var h = initHeaders()
  h.add("authorization", "Bearer secret")
  h.add("proxy-authorization", "Basic proxy")
  h.add("cookie", "sid=1")
  Request(verb: verb, url: parseUrl(target), headers: h, body: "payload")

suite "redirect credential stripping":
  test "Authorization and Proxy-Authorization should be stripped on origin change":
    let r = redirectRequest(req(GET, "https://a.test/x"), 302, "https://b.test/y")
    check not r.headers.contains("authorization")
    check not r.headers.contains("proxy-authorization")

  test "Authorization and Proxy-Authorization should be kept on same-origin redirect":
    let r = redirectRequest(req(GET, "https://a.test/x"), 302, "https://a.test/y")
    check r.headers.get("authorization") == "Bearer secret"
    check r.headers.get("proxy-authorization") == "Basic proxy"

  test "a credential in a header of its own goes along, as documented":
    var q = req(GET, "https://a.test/x")
    q.headers["x-api-key"] = "k"
    check redirectRequest(q, 302, "https://b.test/y").headers.get("x-api-key") == "k"

  test "the Cookie header should always be dropped (recomputed from the jar)":
    let r = redirectRequest(req(GET, "https://a.test/x"), 302, "https://a.test/y")
    check not r.headers.contains("cookie")

  test "a different port should count as a cross-origin change":
    let r = redirectRequest(req(GET, "https://a.test/x"), 307, "https://a.test:8443/y")
    check not r.headers.contains("authorization")
    check not r.headers.contains("proxy-authorization")

suite "a caller's Host header across a redirect (#539)":
  proc hostAfter(base, location: string): string =
    var r = req(GET, base)
    r.headers["host"] = "internal.example"
    redirectRequest(r, 302, location).headers.get("host")

  test "it does not go to another host or port":
    for location in ["https://b.test/y", "//b.test/y", "https://a.test:8443/y",
                     "http://a.test/y"]:
      checkpoint location
      check hostAfter("https://a.test/x", location) == ""

  test "it stays for the same host and port":
    for location in ["/y", "https://A.test/y", "https://a.test:443/y"]:
      checkpoint location
      check hostAfter("https://a.test/x", location) == "internal.example"

suite "a redirect hop must name a host (#435)":
  # RFC 3986 resolution keeps an absolute Location verbatim when its scheme differs
  # from the base's, so a Location with no authority survives as a dialable scheme
  # with an empty host: not dialable, and over TLS no SNI and no certificate
  # identity to check. `buildRequest` never sees a redirect target; what does is
  # `validateRequest`, which every client calls before it dispatches a hop.
  proc follow(r: Request, status: int, location: string) =
    validateRequest(redirectRequest(r, status, location))

  test "a cross-scheme Location with no authority should be rejected":
    for (base, location) in [("https://a.test/x", "http:///y"),
                             ("http://a.test/x", "https:///y"),
                             ("https://a.test/x", "wss:///y")]:
      expect ValueError:
        follow(req(GET, base), 302, location)

  test "the rejection should apply to every redirect status":
    for status in [301, 302, 303, 307, 308]:
      expect ValueError:
        follow(req(POST, "https://a.test/x"), status, "http:///y")

  test "the rejection should name the offending URL":
    var msg = ""
    try: follow(req(GET, "https://a.test/x"), 302, "http:///y")
    except ValueError as e: msg = e.msg
    check "no host" in msg
    check "http:///y" in msg

  test "an authority-less Location under the same scheme is relative, so it keeps the host":
    # std/uri resolves `https:///y` against an https base as a relative reference:
    # the base host is inherited and there is nothing to reject.
    check redirectRequest(req(GET, "https://a.test/x"), 302, "https:///y").url.host ==
      "a.test"
    check redirectRequest(req(GET, "http://a.test/x"), 302, "http:///y").url.host ==
      "a.test"

  test "an ordinary cross-scheme or relative Location should still resolve":
    check redirectRequest(req(GET, "https://a.test/x"), 302, "http://b.test/y").url.host ==
      "b.test"
    check redirectRequest(req(GET, "https://a.test/x"), 302, "//b.test/y").url.host ==
      "b.test"
    check redirectRequest(req(GET, "https://a.test/x"), 302, "/y").url.host == "a.test"

suite "a Location is resolved as RFC 3986 says (#531)":
  proc target(base, location: string): string =
    $redirectRequest(req(GET, base), 302, location).url

  test "the examples of RFC 3986 5.4 hold":
    for (location, expected) in {
        "g": "http://a/b/c/g", "./g": "http://a/b/c/g", "g/": "http://a/b/c/g/",
        "/g": "http://a/g", "//g": "http://g", "?y": "http://a/b/c/d;p?y",
        "g?y": "http://a/b/c/g?y", "#s": "http://a/b/c/d;p?q#s", "g#s": "http://a/b/c/g#s",
        "g?y#s": "http://a/b/c/g?y#s", ";x": "http://a/b/c/;x", "g;x": "http://a/b/c/g;x",
        ".": "http://a/b/c/", "./": "http://a/b/c/", "..": "http://a/b/", "../": "http://a/b/",
        "../g": "http://a/b/g", "../..": "http://a/", "../../": "http://a/",
        "../../g": "http://a/g", "../../../g": "http://a/g", "../../../../g": "http://a/g",
        "/./g": "http://a/g", "/../g": "http://a/g", "g.": "http://a/b/c/g.",
        ".g": "http://a/b/c/.g", "g..": "http://a/b/c/g..", "..g": "http://a/b/c/..g",
        "./../g": "http://a/b/g", "./g/.": "http://a/b/c/g/", "g/./h": "http://a/b/c/g/h",
        "g/../h": "http://a/b/c/h", "g;x=1/./y": "http://a/b/c/g;x=1/y",
        "g;x=1/../y": "http://a/b/c/y", "g?y/./x": "http://a/b/c/g?y/./x",
        "g?y/../x": "http://a/b/c/g?y/../x"}:
      checkpoint location
      check target("http://a/b/c/d;p?q", location) == expected

  test "dot segments never take the slash that ends the host":
    for location in ["/a/../../.evil.test/", "/../.evil.test/", "../../.evil.test/", "/..",
                     "/.", "..", "/a/../..", ".evil.test/", "//a.test/../.evil.test/",
                     "http://a.test/a/../../.evil.test/", "/a/..//../..//.evil.test/"]:
      for base in ["http://a.test", "http://a.test/", "http://a.test/x/y"]:
        checkpoint base & " " & location
        let r = redirectRequest(req(GET, base), 302, location)
        check r.url.requestTarget.startsWith("/")
        check r.url.absoluteTarget.startsWith("http://a.test/")
        check parseUrl(r.url.absoluteTarget).host == "a.test"

  test "a base with an IPv6 address keeps its brackets":
    check target("http://[::1]:8080/x", "/y") == "http://[::1]:8080/y"
    check target("http://[::1]:8080/x/y", "../z") == "http://[::1]:8080/z"

  test "a path without a slash gets one on the request line":
    var u = parseUrl("http://a.test/")
    u.raw.path = ".evil.test/"                      # as a middleware may set it
    check u.absoluteTarget == "http://a.test/.evil.test/"

suite "redirect method rewriting":
  test "303 should switch any method to GET and drop the body":
    let r = redirectRequest(req(POST, "https://a.test/x"), 303, "https://a.test/y")
    check r.verb == GET
    check r.body == ""

  test "303 leaves a HEAD a HEAD":
    let r = redirectRequest(req(HEAD, "https://a.test/x"), 303, "https://a.test/y")
    check r.verb == HEAD
    check r.body == ""

  test "the fields that describe a body go with it, the others stay":
    const about = ["content-type", "content-length", "content-encoding", "content-language",
                   "content-location", "transfer-encoding", "expect", "trailer"]
    var r = req(POST, "https://a.test/x")
    for name in about: r.headers.add(name, "x")
    r.headers.add("accept", "x")
    for status in [301, 302, 303]:
      let hop = redirectRequest(r, status, "https://a.test/y")
      for name in about: check not hop.headers.contains(name)
      check hop.headers.contains("accept")
    for status in [307, 308]:
      let hop = redirectRequest(r, status, "https://a.test/y")
      for name in about: check hop.headers.contains(name)

  test "302 on a POST should degrade to GET":
    let r = redirectRequest(req(POST, "https://a.test/x"), 302, "https://a.test/y")
    check r.verb == GET
    check r.body == ""

  test "307 should preserve the method and body":
    let r = redirectRequest(req(POST, "https://a.test/x"), 307, "https://a.test/y")
    check r.verb == POST
    check r.body == "payload"

suite "streamed bodies across a redirect (#295)":
  # `preservesBody` is the guard `followRedirects` applies before rewriting: a
  # non-replayable (streamed) body may only follow a hop that drops the body, since
  # its producer was drained by the first attempt and cannot rewind.
  test "307/308 preserve the body for every method":
    for verb in [GET, HEAD, POST, PUT, PATCH]:
      check preservesBody(307, verb)
      check preservesBody(308, verb)

  test "303 always drops the body, so the hop is safe to follow":
    for verb in [GET, HEAD, POST, PUT, PATCH]:
      check not preservesBody(303, verb)

  test "301/302 preserve the body of a GET/HEAD, which is never rewritten":
    check preservesBody(301, GET)
    check preservesBody(302, GET)
    check preservesBody(301, HEAD)
    check preservesBody(302, HEAD)

  test "301/302 drop the body of a method that degrades to GET":
    check not preservesBody(301, POST)
    check not preservesBody(302, POST)
    check not preservesBody(302, PUT)
    check not preservesBody(302, PATCH)

  test "a 301/302 on a GET keeps the stream, which is why it must not be followed":
    # The rewrite itself is a no-op for GET: bodyStream survives it, so following the
    # hop would re-pull a spent producer. followRedirects breaks on this combination.
    var r = req(GET, "https://a.test/x")
    r.bodyStream = proc(): string = ""
    r.hasStreamedBody = true
    let hop = redirectRequest(r, 302, "https://a.test/y")
    check hop.verb == GET
    check hop.bodyStream != nil          # unchanged: the body would be replayed
    check preservesBody(302, r.verb)     # so the caller must surface the 302

  test "a 302 on a POST rewrites to a bodyless GET and clears the stream":
    var r = req(POST, "https://a.test/x")
    r.bodyStream = proc(): string = ""
    r.hasStreamedBody = true
    let hop = redirectRequest(r, 302, "https://a.test/y")
    check hop.verb == GET
    check hop.bodyStream == nil
    check not hop.hasStreamedBody
    check not preservesBody(302, r.verb)

suite "a body-dropping hop sends no body at all (#395)":
  # `preservesBody` is false exactly when the rewrite drops the body, and that is the
  # signal `followRedirects` uses to stop threading the async producer into the next
  # hop. Nothing may survive the rewrite that would frame a body on the wire: a
  # leftover producer would make the rewritten GET a `Transfer-Encoding: chunked`
  # request with a lone `0\r\n\r\n` body.
  test "a 303 leaves nothing on the hop that would frame a body":
    for verb in [POST, PUT, PATCH, GET]:
      var r = req(verb, "https://a.test/x")
      r.trailers.add("x-checksum", "abc")
      r.bodyStream = proc(): string = ""
      r.hasStreamedBody = true
      let hop = redirectRequest(r, 303, "https://a.test/y")
      check not preservesBody(303, verb)   # so the producer is dropped too
      check hop.verb == GET
      check hop.body == ""
      check hop.bodyStream == nil
      check not hop.hasStreamedBody
      check hop.trailers.len == 0

  test "a 301/302 off a non-GET/HEAD method leaves nothing that would frame a body":
    for status in [301, 302]:
      var r = req(POST, "https://a.test/x")
      r.trailers.add("x-checksum", "abc")
      r.bodyStream = proc(): string = ""
      r.hasStreamedBody = true
      let hop = redirectRequest(r, status, "https://a.test/y")
      check not preservesBody(status, POST)
      check hop.verb == GET
      check hop.body == ""
      check hop.bodyStream == nil
      check not hop.hasStreamedBody
      check hop.trailers.len == 0

  test "a hop that keeps the body keeps its framing, so it is never auto-followed":
    # The mirror image: 307 preserves everything, which is why a non-replayable body
    # makes `followRedirects` surface the 3xx instead of re-sending it (#295).
    var r = req(POST, "https://a.test/x")
    r.bodyStream = proc(): string = ""
    r.hasStreamedBody = true
    let hop = redirectRequest(r, 307, "https://a.test/y")
    check preservesBody(307, POST)
    check hop.verb == POST
    check hop.bodyStream != nil
    check hop.hasStreamedBody

suite "sink gate redirect delivery":
  # The gate must mirror followRedirects exactly: a hop is surfaced (so its body IS
  # delivered to the caller's sink) only when the hop would carry a non-replayable
  # body forward, which is `preservesBody` -- not 307/308 alone.
  proc gateFor(verb: HttpVerb, replayable: bool): SinkGate =
    result = newSinkGate()
    result.hops = 0
    result.redirectLimit = 5
    result.hopReplayable = replayable
    result.hopVerb = verb
    result.http = {H1, H2}

  proc redirectHeaders(): Headers =
    result = initHeaders()
    result.add("location", "https://b.test/y")

  test "a non-replayable GET taking a 301 is surfaced, so its body is delivered":
    # followRedirects breaks here (301 keeps a GET's body), so the 301 IS the final
    # response and its body belongs to the sink.
    let g = gateFor(GET, replayable = false)
    check g.wantsDelivery("HTTP/1.1", 301, redirectHeaders())
    check g.wantsDelivery("HTTP/1.1", 302, redirectHeaders())

  test "a non-replayable POST taking a 301 is followed, so nothing is delivered":
    # 301 rewrites the POST to a bodyless GET: no stream to replay, the hop is
    # followed, and the redirect body must never reach the sink.
    let g = gateFor(POST, replayable = false)
    check not g.wantsDelivery("HTTP/1.1", 301, redirectHeaders())
    check not g.wantsDelivery("HTTP/1.1", 302, redirectHeaders())
    check not g.wantsDelivery("HTTP/1.1", 303, redirectHeaders())

  test "a non-replayable POST taking a 307 is surfaced, so its body is delivered":
    let g = gateFor(POST, replayable = false)
    check g.wantsDelivery("HTTP/1.1", 307, redirectHeaders())
    check g.wantsDelivery("HTTP/1.1", 308, redirectHeaders())

  test "a replayable GET taking a 301 is followed, so nothing is delivered":
    let g = gateFor(GET, replayable = true)
    check not g.wantsDelivery("HTTP/1.1", 301, redirectHeaders())
    check not g.wantsDelivery("HTTP/1.1", 307, redirectHeaders())

  test "a redirect past the limit is surfaced whatever the hop looks like":
    let g = gateFor(POST, replayable = true)
    g.hops = 5                     # the limit is spent: nothing more is followed
    check g.wantsDelivery("HTTP/1.1", 302, redirectHeaders())

  test "a 3xx without a Location is not a followable redirect":
    let g = gateFor(GET, replayable = true)
    check g.wantsDelivery("HTTP/1.1", 302, initHeaders())
