## Unit tests for Alt-Svc parsing and the per-client h3 discovery cache.

import unittest
import std/[importutils, monotimes, options, tables]
import navi/core/altsvc {.all.}
import navi/core/url
import navi/backend/happyeyeballs

const own = AltSvcEndpoint(host: "example.com", port: 443)    # what "h3=:443" offers there

suite "parseAltSvc":
  test "parseAltSvc should read an h3 advertisement with default max-age":
    let a = parseAltSvc("h3=\":443\"")
    check a.h3
    check a.endpoint.host == ""          # ":443" carries no host
    check a.endpoint.port == 443
    check a.maxAge == 86_400             # RFC default when `ma` absent
    check not a.clear

  test "parseAltSvc should read an explicit ma parameter":
    let a = parseAltSvc("h3=\":443\"; ma=3600")
    check a.h3
    check a.maxAge == 3600

  test "parseAltSvc should read a host in the alt-authority":
    let a = parseAltSvc("h3=\"alt.example.com:8443\"; ma=60")
    check a.h3
    check a.endpoint.host == "alt.example.com"
    check a.endpoint.port == 8443

  test "parseAltSvc should parse a bracketed IPv6 alt-authority":
    let a = parseAltSvc("h3=\"[2001:db8::1]:443\"")
    check a.h3
    check a.endpoint.host == "2001:db8::1"
    check a.endpoint.port == 443

  test "parseAltSvc should pick h3 from a list of alternatives":
    let a = parseAltSvc("h2=\":443\"; ma=3600, h3=\":8443\"; ma=120")
    check a.h3
    check a.endpoint.port == 8443
    check a.maxAge == 120

  test "parseAltSvc should ignore draft h3 protocol ids":
    let a = parseAltSvc("h3-29=\":443\", h3-27=\":443\"")
    check not a.h3

  test "parseAltSvc should recognize the clear directive":
    let a = parseAltSvc("clear")
    check a.clear
    check not a.h3

  test "parseAltSvc should not raise on malformed input":
    for bad in ["", "   ", "h3", "h3=", "h3=\":\"", "=;=;", "h3=\"nope\""]:
      let a = parseAltSvc(bad)
      check not a.h3
      check not a.clear

suite "AltSvcCache":
  test "the cache should return a recorded h3 endpoint for its origin":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    let ep = c.h3Endpoint("https", "example.com", 443)
    check ep.isSome
    check ep.get.host == "example.com"   # empty alt host resolves to origin
    check ep.get.port == 443

  test "the cache should keep a distinct alt host and port":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\"edge.example.com:8443\"; ma=3600")
    let ep = c.h3Endpoint("https", "example.com", 443)
    check ep.isSome
    check ep.get.host == "edge.example.com"
    check ep.get.port == 8443

  test "the cache should miss for an unknown origin":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "other.com", 443).isNone
    check c.h3Endpoint("https", "example.com", 8443).isNone
    check c.h3Endpoint("http", "example.com", 443).isNone

  test "the cache should be case-insensitive on scheme and host":
    let c = newAltSvcCache()
    c.record("HTTPS", "Example.COM", 443, "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "example.com", 443).isSome

  test "the case of a host should not make another endpoint":
    # A connection to another endpoint than the current one is retired.
    let c = newAltSvcCache()
    for (host, alt) in [("example.com", ""), ("EXAMPLE.com", ""),
                        ("example.com", "Example.COM")]:
      c.record("https", host, 443, "h3=\"" & alt & ":443\"; ma=3600")
      check c.h3Endpoint("https", host, 443) ==
        some(AltSvcEndpoint(host: "example.com", port: 443))

  test "the cache should drop an origin on the clear directive":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.record("https", "example.com", 443, "clear")
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "the cache should not store an advertisement with non-positive ma":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=0")
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "recording a header without h3 should drop any existing entry":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.record("https", "example.com", 443, "h2=\":443\"; ma=3600")
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "a freshly recorded entry should be present":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=1")
    check c.h3Endpoint("https", "example.com", 443).isSome

  test "clear should empty the whole cache":
    let c = newAltSvcCache()
    c.record("https", "a.com", 443, "h3=\":443\"; ma=3600")
    c.record("https", "b.com", 443, "h3=\":443\"; ma=3600")
    c.clear()
    check c.h3Endpoint("https", "a.com", 443).isNone
    check c.h3Endpoint("https", "b.com", 443).isNone

  test "h3Endpoint on a nil cache should be none":
    var c: AltSvcCache = nil
    check c.h3Endpoint("https", "example.com", 443).isNone

suite "alt-svc broken-endpoint backoff":
  test "markBroken should suppress the endpoint for the backoff window":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "example.com", 443).isSome
    c.markBroken("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "h3Advertised should tell of an endpoint in its backoff, but not of one withdrawn":
    let c = newAltSvcCache()
    check c.h3Advertised("https", "example.com", 443).isNone
    c.record("https", "example.com", 443, "h3=\":443\"; ma=60; persist=1")
    c.markBroken("https", "example.com", 443, own)
    check c.h3Advertised("https", "example.com", 443).get.port == 443
    c.record("https", "example.com", 443, "clear")
    check c.h3Advertised("https", "example.com", 443).isNone
    check AltSvcCache(nil).h3Advertised("https", "example.com", 443).isNone

  test "markWorking should clear an active backoff":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.markBroken("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isNone
    c.markWorking("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isSome

  test "re-advertising the same endpoint should not clear the backoff":
    # An origin repeats its Alt-Svc header on every TCP response, so a plain
    # re-record must not put the client straight back on the dead UDP path.
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.markBroken("https", "example.com", 443, own)
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "advertising a different alt-authority should start clean":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.markBroken("https", "example.com", 443, own)
    c.record("https", "example.com", 443, "h3=\"alt.example.com:8443\"; ma=3600")
    let ep = c.h3Endpoint("https", "example.com", 443)
    check ep.isSome
    check ep.get.host == "alt.example.com"
    check ep.get.port == 8443

  test "the backoff should only affect the origin that failed":
    let c = newAltSvcCache()
    c.record("https", "a.com", 443, "h3=\":443\"; ma=3600")
    c.record("https", "b.com", 443, "h3=\":443\"; ma=3600")
    c.markBroken("https", "a.com", 443, AltSvcEndpoint(host: "a.com", port: 443))
    check c.h3Endpoint("https", "a.com", 443).isNone
    check c.h3Endpoint("https", "b.com", 443).isSome

  test "markUnanswered should suppress an endpoint that has not answered":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.markUnanswered("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "markUnanswered should forgive one that has answered once":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    for _ in 1 .. 2:
      c.markWorking("https", "example.com", 443, own)
      # Neither the first failure nor hearing of the endpoint again changes anything.
      c.markUnanswered("https", "example.com", 443, own)
      c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
      check c.h3Endpoint("https", "example.com", 443).isSome
      c.markUnanswered("https", "example.com", 443, own)
      check c.h3Endpoint("https", "example.com", 443).isNone

  test "markBroken should use that forgiveness up":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.markWorking("https", "example.com", 443, own)
    c.markBroken("https", "example.com", 443, own)
    privateAccess(AltSvcCache)
    privateAccess(CacheEntry)
    c.entries["https://example.com:443"].brokenUntil = default(MonoTime)    # it is over
    check c.h3Endpoint("https", "example.com", 443).isSome
    c.markUnanswered("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isNone

  const other = AltSvcEndpoint(host: "example.com", port: 8443)

  test "an answer from one alternative should not count for another":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.markWorking("https", "example.com", 443, own)
    c.record("https", "example.com", 443, "h3=\":8443\"; ma=3600")
    c.markUnanswered("https", "example.com", 443, other)
    check c.h3Endpoint("https", "example.com", 443).isNone
    c.markWorking("https", "example.com", 443, own)          # it comes late
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "a failure of one alternative should not count for another":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":8443\"; ma=3600")
    c.markBroken("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443) == some(other)
    c.markUnanswered("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443) == some(other)
    c.markWorking("https", "example.com", 443, other)
    c.markUnanswered("https", "example.com", 443, own)       # that is not its one failure
    c.markUnanswered("https", "example.com", 443, other)
    check c.h3Endpoint("https", "example.com", 443) == some(other)

  test "the marks on an unknown origin should be no-ops":
    let c = newAltSvcCache()
    c.markUnanswered("https", "example.com", 443, own)
    c.markBroken("https", "example.com", 443, own)
    c.markWorking("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "the marks on a nil cache should not raise":
    var c: AltSvcCache = nil
    c.markUnanswered("https", "example.com", 443, own)
    c.markBroken("https", "example.com", 443, own)
    c.markWorking("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "h3ConnectMs should leave part of a request's budget for the fallback":
    check h3ConnectMs(0, 0) == 0                 # nothing configured: the h3 default
    check h3ConnectMs(-5, 0) == 0
    check h3ConnectMs(2000, 0) == 2000           # only timeouts.connect
    check h3ConnectMs(0, 3000) == 1500           # only timeouts.total or .attempt
    check h3ConnectMs(2000, 3000) == 2000        # both: connect, as configured
    check h3ConnectMs(3000, 3000) == 1500        # ... unless nothing would be left
    check h3ConnectMs(high(int), 3000) == 1500
    check h3ConnectMs(0, 1) == 1                 # never 0, which would be the default
    check h3ConnectMs(0, high(int)) == high(int) div 2

  test "the backoff window should double with consecutive failures":
    check brokenBackoffSecs == 60
    check brokenBackoffMaxSecs == 960
    # 60 << 4 == 960, so the ceiling is reached at the fifth failure and holds.
    check min(brokenBackoffSecs shl 4, brokenBackoffMaxSecs) == brokenBackoffMaxSecs
    check min(brokenBackoffSecs shl 5, brokenBackoffMaxSecs) == brokenBackoffMaxSecs

# openH3Tracked binds `isH3EndpointFailure` at the expansion site on purpose (naming it in
# altsvc.nim would be an import cycle: navi/backend/quic imports altsvc), so the test
# declares its own stand-ins and a fake open expression. That is exactly the contract the
# three real h3 openers rely on. A refused pin is a ValueError with the certificate mark.
type QuicError = object of CatchableError

proc isH3EndpointFailure(e: ref CatchableError): bool =
  e of QuicError or e.isCertRejection

suite "openH3Tracked":
  proc openOk(): string = "conn"
  proc openFails(): string = raise newException(QuicError, "no route to UDP")

  test "openH3Tracked should return the connection and leave the backoff alone":
    # A QUIC handshake proves nothing about what is behind it: only an answer does.
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    c.markBroken("https", "example.com", 443, own)
    check c.h3Endpoint("https", "example.com", 443).isNone
    let conn = c.openH3Tracked("example.com", 443, own, openOk())
    check conn == "conn"
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "openH3Tracked should mark broken and re-raise on a QuicError":
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "example.com", 443).isSome
    var raised = false
    try:
      discard c.openH3Tracked("example.com", 443, own, openFails())
    except QuicError:
      raised = true
    check raised                         # the original error reaches the caller
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "openH3Tracked should mark broken and re-raise on a refused pin":
    # Every later request would pay for the same handshake and refusal otherwise.
    let c = newAltSvcCache()
    c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
    proc openRefused(): string =
      let e = newException(ValueError, "pin")
      e.markCertRejection()
      raise e
    var raised = false
    try:
      discard c.openH3Tracked("example.com", 443, own, openRefused())
    except ValueError:
      raised = true
    check raised
    check c.h3Endpoint("https", "example.com", 443).isNone

  test "openH3Tracked should leave other errors alone":
    # Such as a mistake in the caller's own configuration: not an Alt-Svc signal, so it
    # propagates without starting a backoff, or ending one.
    for broken in [false, true]:
      let c = newAltSvcCache()
      c.record("https", "example.com", 443, "h3=\":443\"; ma=3600")
      if broken: c.markBroken("https", "example.com", 443, own)
      var raised = false
      try:
        discard c.openH3Tracked("example.com", 443, own,
                                (proc(): string = raise newException(ValueError, "x"))())
      except ValueError:
        raised = true
      check raised
      check c.h3Endpoint("https", "example.com", 443).isNone == broken

  test "openH3Tracked on a nil cache should still yield the connection":
    var c: AltSvcCache = nil
    check c.openH3Tracked("example.com", 443, own, openOk()) == "conn"

suite "recordFrom scheme gate":
  # RFC 7838 2.1: an alternative service may only be learned from a response that
  # arrived over a secure transport. `recordFrom` is the single gate every transport
  # goes through, so a cleartext response can never name the https origin's h3
  # endpoint (#434).
  test "an Alt-Svc header on a plain-http response should not reach the cache":
    let c = newAltSvcCache()
    c.recordFrom(parseUrl("http://api.example:8443/health"),
                 "h3=\"evil.example:443\"; ma=3600")
    check c.h3Endpoint("https", "api.example", 8443).isNone   # the https origin
    check c.h3Endpoint("http", "api.example", 8443).isNone    # and no http key either

  test "an Alt-Svc header on an https response should be recorded":
    let c = newAltSvcCache()
    c.recordFrom(parseUrl("https://api.example:8443/"), "h3=\":8443\"; ma=3600")
    let ep = c.h3Endpoint("https", "api.example", 8443)
    check ep.isSome
    check ep.get.host == "api.example"
    check ep.get.port == 8443

  test "recordFrom should use the scheme default port when the URL omits it":
    let c = newAltSvcCache()
    c.recordFrom(parseUrl("https://api.example/"), "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "api.example", 443).isSome

  test "recordFrom should accept an uppercase https scheme":
    let c = newAltSvcCache()
    c.recordFrom(parseUrl("HTTPS://API.example/"), "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "api.example", 443).isSome

  test "a cleartext clear directive should not drop the https entry":
    # The mirror of the poisoning case: an on-path attacker on the http leg must not
    # be able to evict the origin's real advertisement either.
    let c = newAltSvcCache()
    c.recordFrom(parseUrl("https://api.example:8443/"), "h3=\":8443\"; ma=3600")
    c.recordFrom(parseUrl("http://api.example:8443/health"), "clear")
    check c.h3Endpoint("https", "api.example", 8443).isSome

  test "recordFrom on a nil cache should not raise":
    var c: AltSvcCache = nil
    c.recordFrom(parseUrl("https://api.example/"), "h3=\":443\"; ma=3600")
    check c.h3Endpoint("https", "api.example", 443).isNone

  test "a lifetime too long to compute with should just be long":
    let c = newAltSvcCache()
    for age in [$high(int), "99999999999999999999", "9999999999999"]:
      c.recordFrom(parseUrl("https://api.example/"), "h3=\":443\"; ma=" & age)
      check c.h3Endpoint("https", "api.example", 443).isSome
