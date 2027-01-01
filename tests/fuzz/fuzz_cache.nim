## Fuzz target: the response cache.
##
## The input is a script of responses that arrive, requests, changes and time that passes.
## Each body says which response it came with, so that the target can tell for every hit
## whether it may be used: same URL, same credentials, the same values for what the response
## varies on, not changed since, and not one that must not be stored.
import std/[strutils, tables, times]
import navi/core/[headers, request, response, url]
import navi/private/mw/httpcache
include ./fuzzlib

const
  urls = ["https://a.test/", "https://a.test/x", "https://a.test/x?y", "http://a.test/x",
          "https://b.test/x", "https://A.test:443/x"]
  asked = ["", "max-age=0", "no-cache", "max-stale", "max-stale=5", "min-fresh=10",
           "only-if-cached", "no-store"]
  maxBytes = 20_000
  maxEntries = 8

type Stored = object
  uri, who: string
  verb: HttpVerb
  req: Request
  resp: Response
  at: Time
  epoch: int
  auth: seq[string]

fuzzMain:
  var cur = Cursor(data: input)
  let store = newCacheStore(maxBytes, maxEntries)
  let config = NaviConfigBase(decompress: true, maxRedirects: 20)
  var now = fromUnix(1_700_000_000)
  var known: Table[string, Stored]
  var epochs: CountTable[string]                 # by URI: how often it was changed
  var serial = 0

  proc nextRequest(cur: var Cursor): Request =
    let (a, b) = (cur.nextByte, cur.nextByte)
    result = Request(verb: (if (a and 8) != 0: HEAD else: GET),
                     url: parseUrl(urls[(a and 7) mod urls.len]))
    if (a and 16) != 0: result.headers.add("Authorization", "user" & $((a shr 5) and 1))
    if (a and 64) != 0: result.headers.add("accept", $(b and 3))
    if (a and 128) != 0: result.headers.add("Cookie", $((b shr 2) and 3))
    if (b shr 4) != 0: result.headers.add("cache-control", asked[(b shr 4) and 7])

  proc check(lk: Lookup, req: Request, who: string) =
    if lk.kind == fMiss: return
    let resp = lk.toResponse
    doAssert resp.body in known, "a body that nobody sent"
    let s = known[resp.body]
    doAssert s.uri == req.url.originKey & req.url.requestTarget, "of another URL"
    doAssert s.verb == req.verb and s.who == who and s.resp.status == resp.status
    doAssert s.auth == req.headers.getAll("authorization"), "with other credentials"
    doAssert s.epoch == epochs[s.uri], "changed since"
    for name in varyNames(s.resp):
      doAssert name != "*" and s.req.headers.getAll(name) == req.headers.getAll(name),
        "varies on " & name
    let control = s.resp.headers.getAll("cache-control").join(",").toLowerAscii
    var directives: seq[string]
    for part in control.split(','): directives.add part.strip
    doAssert "no-store" notin directives and "private" notin directives, "stored " & control
    let wants = req.headers.get("cache-control")
    doAssert resp.status in [200, 203, 204, 300, 301, 308, 404, 410], "stored a " & $resp.status
    doAssert wants != "no-store"
    if lk.kind == fFresh:
      doAssert "no-cache" notin directives and wants notin ["no-cache", "max-age=0"],
        "used without asking"
      let came = s.resp.headers.getAll("age")
      var old = 0
      if came.len == 1 and came[0].len in 1 .. 8 and came[0].allCharsInSet(Digits):
        old = parseInt(came[0])
      let age = (now - s.at).inSeconds + old
      var life = -1'i64
      for d in directives:
        if d.startsWith("max-age=") and d.len in 9 .. 16 and d[8 .. ^1].allCharsInSet(Digits):
          let n = int64(parseInt(d[8 .. ^1]))
          life = if life < 0: n else: min(life, n)
      if "max-age" notin control and s.resp.headers.getAll("date").len == 0 and
         s.resp.headers.getAll("expires") == @["Wed, 09 Jun 1999 10:18:14 GMT"]: life = 0
      if life >= 0:
        let grace = if "must-revalidate" in directives: 0'i64
                    elif wants == "max-stale": 1_000_000_000_000'i64
                    elif wants == "max-stale=5": 5'i64
                    else: 0'i64
        let slack = if wants == "min-fresh=10": 10'i64 else: 0'i64
        doAssert (if grace > 0: age <= life + grace else: age + slack < life + ord(slack > 0)),
          "stale: " & $age & " s of " & $life & ", " & control & ", asked " & wants
      if wants notin ["max-stale", "max-stale=5"]:
        for d in directives:
          if d.startsWith("max-age=") and d.len in 9 .. 16 and
             d[8 .. ^1].allCharsInSet(Digits):
            doAssert age < parseInt(d[8 .. ^1]), "stale after " & $age & " s: " & d
      doAssert parseInt(resp.headers.get("age")) >= min(age, high(int32)), "younger than it is"
    else:
      doAssert lk.revalidationHeaders.len > 0
      let updated = lk.refreshed(initResponse(304, "", "HTTP/1.1",
        initHeaders({"etag": "new", "content-length": "1"}), ""))
      doAssert updated.body == resp.body and updated.headers.get("etag") == "new"
      doAssert updated.headers.getAll("content-length") ==
        s.resp.headers.getAll("content-length"), "the length of the 304"

  # A response for one client is not for another that checks less, or asks another server.
  block:
    let req = Request(verb: GET, url: parseUrl(urls[0]))
    var other = NaviConfigBase(decompress: true, maxRedirects: 20)
    other.tls.insecureSkipVerify = true
    doAssert identity(config, req) != identity(other, req)
    var sock = NaviConfigBase(decompress: true, maxRedirects: 20)
    sock.unixSocket = "/x"
    doAssert identity(config, req) != identity(sock, req)
    var hosted = req
    hosted.headers.add("Host", "h")
    doAssert identity(config, req) != identity(config, hosted)
  while not cur.done:
    let op = cur.nextByte
    case op and 7
    of 0, 1, 2:                                  # a response
      let req = cur.nextRequest
      let status = [200, 200, 404, 301, 206, 500, 204, 200][(op shr 3) and 7]
      var headers: Headers
      var held = ""
      let text = cur.nextPart
      try:
        for line in text.split('\n'):
          if not hasCtlChars(line): headers.addFieldLine(held, line)
        headers.addFieldLine(held, "")
      except ValueError: discard                 # the fields up to there
      inc serial
      let body = "body" & $serial & "-" & "x".repeat(if op >= 0xE0: 3000 else: 0)
      let resp = initResponse(status, "", "HTTP/1.1", headers, body)
      let who = identity(config, req)
      let uri = req.url.originKey & req.url.requestTarget
      known[body] = Stored(uri: uri, who: who, verb: req.verb, req: req, resp: resp,
                           at: now, epoch: epochs[uri],
                           auth: req.headers.getAll("authorization"))
      store.storeResponse(req, resp, who, now)
      let back = store.lookup(req, who, now)
      check(back, req, who)
      # The cache has to be good for something.
      if headers.len == 1 and headers.get("cache-control") == "max-age=60" and status == 200 and
         body.len < 100 and not req.headers.contains("cache-control"):
        doAssert back.kind == fFresh, "not stored"
    of 3, 4, 5:
      let req = cur.nextRequest
      let who = identity(config, req)
      check(store.lookup(req, who, now), req, who)
    of 6:
      let url = cur.nextRequest.url
      let started = store.begin(url)
      if (op and 8) != 0:
        store.invalidate(url)
        doAssert store.overtaken(started)
        epochs.inc url.originKey & url.requestTarget
      else:
        # What a response names is not checked, as it only drops more.
        store.invalidateNamed(url, initResponse(201, "", "HTTP/1.1",
          initHeaders({"Location": cur.nextPart}), ""))
    else: now += initDuration(seconds = [0, 1, 4, 10, 59, 3600, 86_400, 100_000_000][
      (op shr 3) and 7])
    doAssert store.len in 0 .. maxEntries and store.bytes in 0 .. maxBytes, "over the limits"
    doAssert (store.len == 0) == (store.bytes == 0), "the count of bytes is off"
