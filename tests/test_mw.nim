## Batteries middleware: cache + rate-limit cores (unit) and the cache middleware
## end to end on the sync client, plus sync factory instantiation.

import std/[unittest, strutils, times, monotimes, os, sets]
import std/net except TimeoutError
import navi
import navi/mw                                   # sync factories: cache/rateLimit/...
import navi/core/[request, response, headers, url]
import navi/private/mw/[httpcache, ratelimit]    # the pure cores, for unit tests
import ./support_script

proc req(verb: HttpVerb, url: string, hdrs: openArray[(string, string)] = []): Request =
  Request(verb: verb, url: parseUrl(url), headers: initHeaders(hdrs))

proc at(secs: int): Time = fromUnix(1_800_000_000 + secs)

proc resp(status: int, hdrs: openArray[(string, string)], body: string): Response =
  initResponse(status, "OK", "HTTP/1.1", initHeaders(hdrs), body)

suite "cache core (RFC 9111 subset)":
  test "a fresh entry is a hit and serves the stored body":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/a"), resp(200, {"cache-control": "max-age=60"}, "hi"))
    let lk = s.lookup(req(GET, "http://x/a"))
    check lk.kind == fFresh
    check lk.toResponse.body == "hi"

  test "a missing entry is a miss":
    check newCacheStore().lookup(req(GET, "http://x/none")).kind == fMiss

  test "a stale entry with a validator is revalidatable":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/b"),
      resp(200, {"cache-control": "max-age=0", "etag": "\"v1\""}, "hi"))
    let lk = s.lookup(req(GET, "http://x/b"))
    check lk.kind == fStale
    check ("if-none-match", "\"v1\"") in lk.revalidationHeaders

  test "a stale entry without a validator is not usable (miss)":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/c"), resp(200, {"cache-control": "max-age=0"}, "hi"))
    check s.lookup(req(GET, "http://x/c")).kind == fMiss

  test "no-store is never cached":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/d"), resp(200, {"cache-control": "no-store"}, "hi"))
    check s.lookup(req(GET, "http://x/d")).kind == fMiss

  test "non-GET/HEAD requests are not cached":
    let s = newCacheStore()
    s.storeResponse(req(POST, "http://x/e"), resp(200, {"cache-control": "max-age=60"}, "hi"))
    check s.lookup(req(POST, "http://x/e")).kind == fMiss

  test "Vary keys the entry on the named request headers":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/f", {"accept": "application/json"}),
      resp(200, {"cache-control": "max-age=60", "vary": "Accept"}, "json"))
    check s.lookup(req(GET, "http://x/f", {"accept": "application/json"})).kind == fFresh
    check s.lookup(req(GET, "http://x/f", {"accept": "text/xml"})).kind == fMiss

  test "Vary should take every value of a repeated request header into account":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/f2", {"accept": "text/xml", "accept": "a/b"}),
      resp(200, {"cache-control": "max-age=60", "vary": "Accept"}, "both"))
    check s.lookup(req(GET, "http://x/f2", {"accept": "text/xml", "accept": "a/b"})).kind == fFresh
    check s.lookup(req(GET, "http://x/f2", {"accept": "text/xml"})).kind == fMiss

  test "a URL has room for several variants, up to a limit (#648)":
    let s = newCacheStore()
    proc asks(lang: string): Request = req(GET, "http://x/v", {"accept-language": lang})
    proc put(lang: string, cc = "max-age=60") =
      s.storeResponse(asks(lang), resp(200, {"cache-control": cc,
                                             "vary": "Accept-Language"}, lang))
    proc has(lang: string): bool =
      let lk = s.lookup(asks(lang))
      lk.kind == fFresh and lk.toResponse.body == lang
    put "en"
    put "de"
    check has("en") and has("de") and s.len == 2
    put "en"                                        # in the place of the first
    check has("en") and has("de") and s.len == 2
    put("de", "no-store")                           # says nothing about the other
    check has("en") and not has("de") and s.len == 1
    for i in 0 ..< 1000: put $i
    check s.len == 16 and has("999") and not has("en")
    s.invalidate(parseUrl("http://x/v"))
    check s.len == 0 and s.bytes == 0

  test "of two that fit the one stored last is served, whatever it varies on":
    let s = newCacheStore()
    let en = req(GET, "http://x/v", {"accept-language": "en"})
    s.storeResponse(req(GET, "http://x/v"), resp(200, {"cache-control": "max-age=60"}, "old"))
    s.storeResponse(req(GET, "http://x/v", {"accept-language": "de"}),
      resp(200, {"cache-control": "max-age=60", "vary": "Accept-Language"}, "de"))
    check s.lookup(en).kind == fMiss           # "old" was one for "de" as well
    s.storeResponse(en, resp(200, {"cache-control": "max-age=60"}, "new"))
    check s.lookup(en).toResponse.body == "new"
    check s.lookup(req(GET, "http://x/v", {"accept-language": "de"})).toResponse.body == "new"

  test "a 304 refresh should keep every value of a repeated response header":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/g2"),
      resp(200, {"cache-control": "max-age=0", "etag": "\"v1\"", "link": "old"}, "stored"))
    let served = s.lookup(req(GET, "http://x/g2")).refreshed(
      resp(304, {"cache-control": "max-age=60", "link": "a", "link": "b"}, ""))
    check served.headers.getAll("link") == @["a", "b"]

  test "a 304 refresh renews freshness and serves the stored body":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/g"),
      resp(200, {"cache-control": "max-age=0", "etag": "\"v1\""}, "stored"))
    check s.lookup(req(GET, "http://x/g")).kind == fStale
    let served = s.lookup(req(GET, "http://x/g")).refreshed(
      resp(304, {"cache-control": "max-age=60", "etag": "\"v1\""}, ""))
    check served.body == "stored"
    s.storeResponse(req(GET, "http://x/g"), served)
    check s.lookup(req(GET, "http://x/g")).kind == fFresh   # renewed

  test "Age and Date count toward the age (#546)":
    let s = newCacheStore()
    let r = req(GET, "http://x/age")
    s.storeResponse(r, resp(200, {"cache-control": "max-age=60", "age": "3600"}, "old"))
    check s.lookup(r).kind == fMiss
    s.storeResponse(r, resp(200, {"cache-control": "max-age=60", "age": "20"}, "hi"),
                    now = at(0))
    check s.lookup(r, now = at(39)).kind == fFresh
    check s.lookup(r, now = at(39)).toResponse.headers["age"] == "59"
    check s.lookup(r, now = at(40)).kind == fMiss
    s.storeResponse(r, resp(200, {"cache-control": "max-age=60",
                                  "date": "Sat, 01 Jan 2000 00:00:00 GMT"}, "old"))
    check s.lookup(r).kind == fMiss

  test "the request directives (#546)":
    let s = newCacheStore()
    proc kind(cc: string, secs: int): Freshness =
      s.lookup(req(GET, "http://x/cc", {"cache-control": cc}), now = at(secs)).kind
    for etag in ["", "\"1\""]:
      let stale = if etag.len > 0: fStale else: fMiss
      s.storeResponse(req(GET, "http://x/cc"), now = at(0), resp = resp(200,
        {"cache-control": "max-age=60", "etag": etag}, "hi"))
      check kind("", 10) == fFresh
      check kind("no-cache", 10) == stale
      check kind("max-age=0", 0) == stale
      check kind("max-age=10", 9) == fFresh
      check kind("max-age=10", 10) == stale
      check kind("min-fresh=50", 10) == fFresh
      check kind("min-fresh=51", 10) == stale
      check kind("max-stale", 1000) == fFresh
      check kind("max-stale=5", 65) == fFresh
      check kind("max-stale=5", 66) == stale
      check kind("no-store", 10) == fMiss
    s.storeResponse(req(GET, "http://x/cc"), now = at(0), resp = resp(200,
      {"cache-control": "max-age=60, must-revalidate", "etag": "x"}, "hi"))
    check kind("max-stale", 61) == fStale

  test "max-stale counts from an Expires that was over before the Date (#647)":
    let s = newCacheStore()
    proc kind(expires: string, maxStale: string): Freshness =
      s.storeResponse(req(GET, "http://x/ex"), now = at(0), resp = resp(200, {
        "date": "Fri, 15 Jan 2027 08:00:00 GMT", "expires": expires, "etag": "\"1\""}, "hi"))
      s.lookup(req(GET, "http://x/ex", {"cache-control": "max-stale=" & maxStale}),
               now = at(0)).kind
    const past = "Fri, 15 Jan 2027 07:43:20 GMT"              # by 1000 s
    check kind(past, "100") == fStale
    check kind(past, "999") == fStale
    check kind(past, "1000") == fFresh
    check kind("Mon, 01 Jan 1601 00:00:00 GMT", "100") == fStale
    check kind("Mon, 01 Jan 1601 00:00:00 GMT", "") == fFresh       # however stale
    s.storeResponse(req(GET, "http://x/none"), resp(200, {
      "date": "Fri, 15 Jan 2027 08:00:00 GMT", "expires": past}, "hi"))
    check s.lookup(req(GET, "http://x/none", {"cache-control": "max-stale"})).kind == fMiss

  test "a huge or malformed number in Cache-Control does no harm":
    let s = newCacheStore()
    for (value, kind) in {"99999999999999999999": fFresh, "9223372036854775807": fFresh,
                          "-1": fMiss, "soon": fMiss, "": fMiss}:
      s.storeResponse(req(GET, "http://x/n"),
                      resp(200, {"cache-control": "max-age=" & value}, "hi"))
      check s.lookup(req(GET, "http://x/n", {"cache-control":
        "max-stale=99999999999999999999, min-fresh=0"})).kind == kind

  test "a caller's own condition goes past the cache":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/c"), resp(200, {"cache-control": "max-age=60"}, "hi"))
    check s.lookup(req(GET, "http://x/c", {"if-none-match": "x"})).kind == fMiss

  test "a change while the request was on its way (#546)":
    let s = newCacheStore()
    let f = s.begin(parseUrl("http://x/a"))
    check not s.overtaken(f)
    s.invalidate(parseUrl("http://X:80/a#part"))
    check s.overtaken(f)

  test "invalidation reaches every verb, credential and Vary, and no other URL (#546)":
    let s = newCacheStore()
    let r = resp(200, {"cache-control": "max-age=60"}, "hi")
    for who in ["", "a", "b"]:
      for verb in [GET, HEAD]: s.storeResponse(req(verb, "http://x/a"), r, who)
    for url in ["http://x/b", "http://x/c?q", "http://y/b"]:
      s.storeResponse(req(GET, url), r)
    s.invalidate(parseUrl("http://x/a"))
    check s.len == 3
    s.invalidateNamed(parseUrl("http://x/a"),
      resp(201, {"location": "/b", "content-location": "http://y/b"}, ""))
    check s.lookup(req(GET, "http://x/b")).kind == fMiss
    check s.lookup(req(GET, "http://y/b")).kind == fFresh
    check s.len == 2

  test "each part of the identity counts (#543)":
    var seen: HashSet[string]
    template other(change: untyped) =
      block:
        var config {.inject.} = initNaviConfig()
        var sent {.inject.} = req(GET, "http://x/")
        change
        let who = identity(config, sent)
        check who notin seen
        check "secret" notin who
        seen.incl who
    other: discard
    check "" in seen
    other: sent.headers["authorization"] = "secret"
    other: sent.headers["authorization"] = "secret2"
    other: config.auth = digestAuth("u", "secret")
    other: config.auth = digestAuth("u", "secret2")
    other: config.auth = digestAuth("u2", "secret")
    other: config.auth = digestAuth("usecret", "")
    other: sent.headers["host"] = "a.test"
    other: sent.headers["host"] = "b.test"
    other: config.unixSocket = "/a.sock"
    other: config.unixSocket = "/b.sock"
    other: config.tls.insecureSkipVerify = true
    other: config.decompress = false
    other: config.maxRedirects = 0

  test "a server error leaves the entry alone":
    let s = newCacheStore()
    let r = req(GET, "http://x/a")
    s.storeResponse(r, resp(200, {"cache-control": "max-age=60"}, "good"))
    s.storeResponse(r, resp(503, {"cache-control": "max-age=60"}, "bad"))
    check s.lookup(r).toResponse.body == "good"

  test "a 304 updates the fields it may, and is as old as it says":
    let s = newCacheStore()
    let r = req(GET, "http://x/a")
    s.storeResponse(r, resp(200, {"cache-control": "max-age=60", "etag": "1", "age": "50",
      "date": "Sat, 01 Jan 2000 00:00:00 GMT", "content-length": "6",
      "content-encoding": "x", "x-old": "kept", "x-new": "1"}, "stored"))
    let served = s.lookup(r).refreshed(resp(304, {"content-length": "0",
      "content-encoding": "y", "content-range": "z", "connection": "close",
      "transfer-encoding": "chunked", "x-new": "2"}, ""))
    for (name, value) in {"content-length": "6", "content-encoding": "x", "x-old": "kept",
                          "x-new": "2", "age": "", "date": "", "content-range": "",
                          "connection": "", "transfer-encoding": ""}:
      check served.headers.get(name) == value
    s.storeResponse(r, served)
    check s.lookup(r).kind == fFresh

  test "Vary with too many names counts as `*`":
    let s = newCacheStore()
    let r = req(GET, "http://x/a")
    for (n, kind) in {32: fFresh, 33: fMiss}:
      var names: seq[string]
      for i in 0 ..< n: names.add "x-" & $i
      s.storeResponse(r, resp(200, {"cache-control": "max-age=60",
                                    "vary": names.join(",")}, "hi"))
      check s.lookup(r).kind == kind

  test "Pragma: no-cache counts without a Cache-Control":
    let s = newCacheStore()
    s.storeResponse(req(GET, "http://x/a"), resp(200, {"cache-control": "max-age=60"}, "hi"))
    check s.lookup(req(GET, "http://x/a", {"pragma": "no-cache"})).kind == fMiss
    check s.lookup(req(GET, "http://x/a", {"pragma": "no-cache",
                                           "cache-control": "max-age=9"})).kind == fFresh

  test "of two max-age the smaller counts, and the time on the way too":
    let s = newCacheStore()
    let r = req(GET, "http://x/a")
    for value in ["max-age=60, max-age=5", "max-age=5, max-age=60"]:
      s.storeResponse(r, resp(200, {"cache-control": value}, "hi"), now = at(0))
      check s.lookup(r, now = at(4)).kind == fFresh
      check s.lookup(r, now = at(5)).kind == fMiss
    s.storeResponse(r, resp(200, {"cache-control": "max-age=60"}, "hi"), now = at(0),
                    began = at(-20))
    check s.lookup(r, now = at(39)).kind == fFresh
    check s.lookup(r, now = at(40)).kind == fMiss

suite "cache core (bounds, #545)":
  let keep = {"cache-control": "max-age=60"}

  test "the least recently used entry goes first":
    let s = newCacheStore(maxEntries = 3)
    for p in ["a", "b", "c"]: s.storeResponse(req(GET, "http://x/" & p), resp(200, keep, p))
    check s.lookup(req(GET, "http://x/a")).kind == fFresh
    s.storeResponse(req(GET, "http://x/d"), resp(200, keep, "d"))
    check s.len == 3
    for (p, kind) in {"a": fFresh, "b": fMiss, "c": fFresh, "d": fFresh}:
      check s.lookup(req(GET, "http://x/" & p)).kind == kind

  test "bytes are bounded, headers and keys included":
    let s = newCacheStore(maxBytes = 100_000)
    for i in 0 ..< 1000:
      let big = repeat('x', i mod 7 * 1000)
      case i mod 3
      of 0: s.storeResponse(req(GET, "http://x/" & $i), resp(200, keep, big))
      of 1: s.storeResponse(req(GET, "http://x/" & $i & big), resp(200, keep, ""))
      else: s.storeResponse(req(GET, "http://x/" & $i),
                            resp(200, {"cache-control": "max-age=60", "x": big}, ""))
      check s.bytes <= 100_000
    check s.bytes > 80_000
    for i in 0 ..< 1000: s.invalidate(parseUrl("http://x/" & $i))
    for i in countup(1, 1000, 3):
      s.invalidate(parseUrl("http://x/" & $i & repeat('x', i mod 7 * 1000)))
    check s.len == 0
    check s.bytes == 0

  test "an entry over a quarter of the store is not stored":
    let s = newCacheStore(maxBytes = 100_000)
    s.storeResponse(req(GET, "http://x/small"), resp(200, keep, "s"))
    s.storeResponse(req(GET, "http://x/big"), resp(200, keep, repeat('x', 25_000)))
    check s.lookup(req(GET, "http://x/big")).kind == fMiss
    check s.lookup(req(GET, "http://x/small")).kind == fFresh

  test "a store of many entries can be freed":
    # One entry freeing the next from within would run out of stack.
    var freed: bool
    var th: Thread[ptr bool]
    proc fill(freed: ptr bool) {.thread.} =
      {.cast(gcsafe).}:
        block:
          let s = newCacheStore(maxBytes = 1 shl 28, maxEntries = 100_000)
          for i in 0 ..< 100_000:
            s.storeResponse(req(GET, "http://x/" & $i),
                            resp(200, {"cache-control": "max-age=60"}, ""))
          doAssert s.len == 100_000
        freed[] = true
    createThread(th, fill, addr freed)
    joinThread(th)
    check freed

  test "the limits must be positive":
    expect ValueError: discard newCacheStore(maxBytes = 0)
    expect ValueError: discard newCacheStore(maxEntries = 0)

suite "rate-limit core (token bucket)":
  test "asking without getting a token costs nothing (#547)":
    let b = newTokenBucket(perSec = 1, burst = 1)
    let now = epochTime()
    check b.take(now = now) == 0
    for _ in 0 ..< 10: check b.take(now = now) == 1000
    check b.take(now = now - 3600) == 1000        # nor does a clock that is set back
    check b.take(now = now - 3599) == 0

  test "burst tokens go through immediately, then requests are paced":
    let b = newTokenBucket(perSec = 100, burst = 2)
    check b.take() == 0            # burst 1
    check b.take() == 0            # burst 2
    check b.take() > 0             # empty: must wait (~10ms at 100/s)

  test "the wait is the real one, however long":
    let b = newTokenBucket(perSec = 0.001, burst = 1)
    let now = epochTime()
    check b.take(now = now) == 0
    check b.take(now = now) == 1_000_000

  test "a late timer does not lower the rate, and an idle one gives no extra burst":
    let b = newTokenBucket(perSec = 128, burst = 1)
    let now = 1024.0
    check b.take(now = now) == 0
    check b.take(now = now) == 8
    for _ in 0 ..< 8:                                      # all of them are due
      check b.take(waited = true, now = now + 1 / 16) == 0
    check b.take(waited = true, now = now + 1 / 16) == 8
    check b.take(now = now + 3600) == 0
    check b.take(now = now + 3600) == 8

  test "perSec 0 means unlimited":
    let b = newTokenBucket(perSec = 0)
    for _ in 0 ..< 5: check b.take() == 0

const mwBackendName = "sync"
template waitFor(x: untyped): untyped = x

include ./mw_batteries_spec

suite "rateLimit (sync)":
  let canned = NaviMiddleware(proc(ctx: NaviContext) =
    ctx.res = initResponse(200, "OK", "HTTP/1.1", initHeaders(), "ok"))

  test "the wait counts against timeouts.total (#547)":
    let api = withMw(rateLimit(perSec = 0.05, burst = 1), canned)
    api.config.timeouts.total = 200
    check api.get("http://mw.test/").status == 200
    let start = getMonoTime()
    for _ in 0 ..< 3:
      expect TimeoutError: discard api.get("http://mw.test/")
    check (getMonoTime() - start).inMilliseconds < 5000        # and not 20 s each

  test "a wait longer than any single sleep raises at once, too":
    let api = withMw(rateLimit(perSec = 0.001, burst = 1), canned)
    api.config.timeouts.total = 70_000
    discard api.get("http://mw.test/")
    let start = getMonoTime()
    expect TimeoutError: discard api.get("http://mw.test/")
    check (getMonoTime() - start).inMilliseconds < 5000

  test "a cancelled request does not wait":
    let api = withMw(rateLimit(perSec = 0.1, burst = 1), canned)
    discard api.get("http://mw.test/")
    let token = newCancelToken()
    token.cancel()
    let start = getMonoTime()
    expect RequestCancelledError: discard api.get("http://mw.test/", cancel = token)
    check (getMonoTime() - start).inMilliseconds < 5000

  test "what is left of timeouts.total bounds the request itself (#547)":
    let silent = newSocket()          # connects, and never answers
    silent.bindAddr(Port(0), "127.0.0.1")
    silent.listen()
    let url = "http://127.0.0.1:" & $silent.getLocalAddr()[1].int & "/"
    let api = withMw(NaviMiddleware(proc(ctx: NaviContext) =
      sleep(700)
      ctx.next()))
    api.config.timeouts.total = 1000
    for streamed in [false, true]:
      proc chunk(): string {.gcsafe, raises: [CatchableError].} =      # without end
        sleep(20)
        "x"
      let start = getMonoTime()
      expect TimeoutError:
        if streamed: discard api.request(POST, url, body = chunk)
        else: discard api.get(url)
      check (getMonoTime() - start).inMilliseconds in 900 .. 1500      # and not 1700
    silent.close()

suite "parallel with middleware (sync)":
  test "a retry's answer is stored, and an error does not raise":
    let s = startScript(answer(503), answer(200, [fresh60], "one"), answer(404, [fresh60], "no"))
    let api = newNavi()
    api.config.middleware = @[cache()]
    api.config.retry.maxDelay = 10
    for _ in 0 ..< 2:
      let all = api.parallel([s.url("/1"), s.url("/2")])
      check (all[0].body, all[1].status) == ("one", 404)
    check s.stop().len == 3

  test "rateLimit waits for no longer than the whole batch may take":
    let api = withMw(rateLimit(perSec = 1, burst = 1), NaviMiddleware(proc(ctx: NaviContext) =
      ctx.res = initResponse(200, "OK", "HTTP/1.1", initHeaders(), "ok")))
    api.config.timeouts.total = 1500
    let start = getMonoTime()
    expect TimeoutError:        # the third would be sent after two seconds
      discard api.parallel(["http://mw.test/1", "http://mw.test/2", "http://mw.test/3"])
    check (getMonoTime() - start).inMilliseconds in 900 .. 1450      # it does not wait

  test "each request goes through the cache":
    let s = startScript(answer(200, [fresh60], "one"), answer(200, [fresh60], "two"))
    let api = withMw(cache())
    for _ in 0 ..< 2:
      let all = api.parallel([s.url("/1"), s.url("/2")])
      check (all[0].body, all[1].body) == ("one", "two")
    check s.stop().len == 2
