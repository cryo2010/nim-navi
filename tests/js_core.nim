## Parts of navi/core under the JavaScript backend (the name does not match checkmate's
## `t*.nim`, so the native unit runner skips it; CI compiles this with `nim js` and runs it
## under Node). An `int` has 32 bits there, so numbers and dates that are harmless on the
## native clients can overflow it, which is a Defect.
import navi/core/[headers, request, response, retry, url]
import navi/private/mw/httpcache

doAssert int.high == 2147483647, "js `int` should be 32 bits; these checks need that"

proc res(status: int, fields: openArray[(string, string)]): Response =
  initResponse(status, "", "", initHeaders(fields), "body")

block:                                   # Retry-After (#577)
  let policy = RetryPolicy(limit: 3, maxDelay: 5000)
  proc wait(value: string): int = backoffMs(1, res(503, {"retry-after": value}), policy)
  doAssert wait("Wed, 21 Oct 2015 07:28:00 GMT") == 0
  doAssert wait("Sat, 01 Jan 0001 00:00:00 GMT") == 0
  doAssert wait("Fri, 31 Dec 9999 23:59:59 GMT") == 5000
  for secs in ["2147483", "2147484", "2147483647", "2147483648", "9223372036854775808"]:
    doAssert wait(secs) == 5000, secs
  doAssert wait("2") == 2000
  doAssert wait("-1") == 100

block:                                   # the freshness of a cached response (#577)
  let req = Request(verb: GET, url: parseUrl("http://a.test/"))
  proc cached(fields: openArray[(string, string)]): Freshness =
    let store = newCacheStore()
    store.storeResponse(req, res(200, fields))
    store.lookup(req).kind
  doAssert cached({"expires": "Fri, 31 Dec 9999 23:59:59 GMT"}) == fFresh
  doAssert cached({"expires": "Sat, 01 Jan 0001 00:00:00 GMT"}) == fMiss
  doAssert cached({"expires": "Fri, 31 Dec 9999 23:59:59 GMT",
                   "date": "Sat, 01 Jan 0001 00:00:00 GMT"}) == fFresh
  doAssert cached({"cache-control": "max-age=9223372036854775808"}) == fFresh
  doAssert cached({"cache-control": "max-age=none"}) == fMiss

echo "ALL OK: navi/core under Node"
