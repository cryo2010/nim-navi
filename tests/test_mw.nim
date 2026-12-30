## Batteries middleware: cache + rate-limit cores (unit) and the cache middleware
## end to end on the sync client, plus sync factory instantiation.

import std/[unittest, strutils, times, monotimes]
import navi
import navi/mw                                   # sync factories: cache/rateLimit/...
import navi/core/[request, response, headers, url]
import navi/private/mw/[httpcache, ratelimit]    # the pure cores, for unit tests
import ./support                                 # CacheSrv / startCache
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

  test "perSec 0 means unlimited":
    let b = newTokenBucket(perSec = 0)
    for _ in 0 ..< 5: check b.take() == 0

# --- end-to-end cache middleware on the sync client ---------------------------

suite "cache middleware (sync, end to end)":
  test "a fresh response is served from cache without a second request":
    var count = 0
    var c = CacheSrv(count: addr count, requests: 1, maxAge: 300)
    var th: Thread[CacheSrv]
    startCache(th, c)
    var cfg = initNaviConfig()
    cfg.middleware = @[cache()]
    let api = newNavi(cfg)
    let url = "http://127.0.0.1:" & $c.port & "/x"
    check api.get(url).body == "payload"
    check api.get(url).body == "payload"     # served from cache; no 2nd connection
    joinThread(th)
    check count == 1

  test "a stale response is revalidated and refreshed on 304":
    var count = 0
    var c = CacheSrv(count: addr count, requests: 2, maxAge: 0, etag: "\"v1\"")
    var th: Thread[CacheSrv]
    startCache(th, c)
    var cfg = initNaviConfig()
    cfg.middleware = @[cache()]
    let api = newNavi(cfg)
    let url = "http://127.0.0.1:" & $c.port & "/x"
    check api.get(url).body == "payload"     # stored (stale: max-age=0 + ETag)
    let r2 = api.get(url)                     # revalidates -> 304 -> serve stored
    check r2.status == 200
    check r2.body == "payload"
    joinThread(th)
    check count == 2

  test "a no-store response is not cached":
    var count = 0
    var c = CacheSrv(count: addr count, requests: 2, noStore: true)
    var th: Thread[CacheSrv]
    startCache(th, c)
    var cfg = initNaviConfig()
    cfg.middleware = @[cache()]
    let api = newNavi(cfg)
    let url = "http://127.0.0.1:" & $c.port & "/x"
    discard api.get(url)
    discard api.get(url)                      # not cached: both hit the server
    joinThread(th)
    check count == 2

const mwBackendName = "sync"
template waitFor(x: untyped): untyped = x

include ./mw_batteries_spec

suite "rateLimit (sync)":
  test "the wait counts against timeouts.total (#547)":
    let origin = NaviMiddleware(proc(ctx: NaviContext) =
      ctx.res = initResponse(200, "OK", "HTTP/1.1", initHeaders(), "ok"))
    let api = withMw(rateLimit(perSec = 0.05, burst = 1), origin)
    api.config.timeouts.total = 200
    check api.get("http://mw.test/").status == 200
    let start = getMonoTime()
    for _ in 0 ..< 3:
      expect TimeoutError: discard api.get("http://mw.test/")
    check (getMonoTime() - start).inMilliseconds < 5000        # and not 20 s each

  test "what is left of timeouts.total bounds the request itself (#547)":
    var left = 0
    let api = withMw(
      NaviMiddleware(proc(ctx: NaviContext) =
        try: ctx.next()
        finally: left = ctx.req.deadlineMs),
      rateLimit(perSec = 20, burst = 1))
    api.config.timeouts.total = 5000
    let s = startScript(answer(200), answer(200))
    discard api.get(s.url)
    discard api.get(s.url)
    check left in 1 .. 4990
    discard s.stop()
