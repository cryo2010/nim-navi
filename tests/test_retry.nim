## Retry backoff unit tests, focused on Retry-After parsing (RFC 9110).
import unittest
from std/os import sleep
import navi/core/[headers, response, retry, request]
import navi/backend/timing

proc respWith(retryAfter: string): Response =
  var h = initHeaders()
  if retryAfter.len > 0: h.add("retry-after", retryAfter)
  initResponse(503, "Service Unavailable", "HTTP/1.1", h, "")

let policy = RetryPolicy(limit: 3, maxDelay: 5000)

suite "retry backoff (Retry-After)":
  test "an overflowing Retry-After does not crash and is clamped (#236)":
    # `parseInt(raw) * 1000` would overflow int64 for a value above ~9.2e15 and
    # raise OverflowDefect -- not a CatchableError, so it escapes every handler and
    # crashes the process (a remotely triggerable crash from a single header). It
    # must be clamped before the multiply; the result is then bounded by maxDelay.
    check backoffMs(1, respWith("10000000000000000"), policy) == 5000

  test "a normal delta-seconds Retry-After is honored, bounded by maxDelay":
    check backoffMs(1, respWith("2"), policy) == 2000
    check backoffMs(1, respWith("999999"), policy) == 5000   # clamped to maxDelay

  test "a delta-seconds Retry-After of any length is capped, not ignored (#577)":
    for secs in ["2147483648", "9223372036854775808", "99999999999999999999999"]:
      check backoffMs(1, respWith(secs), policy) == 5000
    check backoffMs(1, respWith("+5"), policy) == 100        # not a row of digits

  test "a past HTTP-date Retry-After clamps to 0":
    check backoffMs(1, respWith("Wed, 09 Jun 2021 10:18:14 GMT"), policy) == 0

  test "an HTTP-date Retry-After far away is capped (#577)":
    check backoffMs(1, respWith("Fri, 31 Dec 9999 23:59:59 GMT"), policy) == 5000

  test "a malformed HTTP-date Retry-After falls back to exponential backoff (#530)":
    # Each of these raised a Defect in `times.parse`, which ends the program.
    for raw in ["Sun, 06 Nov 2094 08:49:61 GMT", "Sun, 06 Nov 2094 08:60:00 GMT"]:
      check backoffMs(1, respWith(raw), policy) == 100
    # This one can be read: the zone is always GMT.
    check backoffMs(1, respWith("Sun, 06 Nov 2094 08:49:37 GM"), policy) == 5000

  test "a budget that has just run out is not taken for no budget":
    let ends = initRetryDeadline(1)
    sleep(5)
    check ends.isSpent
    check ends.attemptBudgetMs == 1              # 0 would mean without a limit
    check initRetryDeadline(0).attemptBudgetMs == 0

  test "all three date forms of RFC 9110 are honored":
    for raw in ["Sun, 06 Nov 2094 08:49:37 GMT", "Sunday, 06-Nov-44 08:49:37 GMT",
                "Sun Nov  6 08:49:37 2094"]:
      check backoffMs(1, respWith(raw), policy) == 5000

  test "the longest maxDelay still gives a wait that a timer can take (#530)":
    # The timers add it to the clock, and that sum overflowed.
    let longest = RetryPolicy(limit: 3, maxDelay: high(int))
    check backoffMs(1, respWith("9999999999999"), longest) == maxBudgetMs
    check backoffMs(1, respWith("Sun, 06 Nov 2094 08:49:37 GMT"), longest) == maxBudgetMs

  test "a maxDelay of 0 or less means no wait, not one without a limit (#630)":
    for delay in [0, -1, low(int)]:
      let atOnce = RetryPolicy(limit: 3, maxDelay: delay)
      for raw in ["5", "9999999999999", "Sun, 06 Nov 2094 08:49:37 GMT", ""]:
        check backoffMs(1, respWith(raw), atOnce) == 0
      check backoffMs(3, respWith(""), atOnce) == 0

  test "a policy built by hand has the default maxDelay (#630)":
    let byHand = RetryPolicy(limit: 3)
    check byHand.maxDelay == defaultRetryPolicy().maxDelay
    check backoffMs(1, respWith(""), byHand) == 100

  test "a negative Retry-After falls back to exponential backoff":
    check backoffMs(1, respWith("-5"), policy) == 100        # attempt 1: 100 * 2^0

  test "no Retry-After uses exponential backoff":
    check backoffMs(1, respWith(""), policy) == 100
    check backoffMs(2, respWith(""), policy) == 200

suite "retry.noReplay (#538)":
  test "it rules out a retry after an error, whatever the limit and the method":
    for verb in [GET, POST]:
      var p = defaultRetryPolicy()
      p.limit = 5
      check shouldRetryAfterError(0, true, verb, p) == (verb == GET)
      p.noReplay = true
      check not shouldRetryAfterError(0, true, verb, p)

  test "a status is an answer and still retried":
    var p = defaultRetryPolicy()
    p.noReplay = true
    check shouldRetryAfterResponse(0, 503, true, GET, p)
    check not shouldRetryAfterResponse(p.limit, 503, true, GET, p)

suite "per-attempt budget (#375)":
  test "the smaller of the per-attempt cap and the remaining total wins":
    check effectiveAttemptMs(1000, 200) == 200   # attempt cap is tighter
    check effectiveAttemptMs(200, 1000) == 200   # remaining total is tighter
    check effectiveAttemptMs(300, 300) == 300    # equal

  test "an unset per-attempt cap falls back to the remaining total":
    check effectiveAttemptMs(500, 0) == 500
    check effectiveAttemptMs(0, 0) == 0          # both unbounded stays unbounded

  test "an unbounded total lets the per-attempt cap bound each try alone":
    check effectiveAttemptMs(0, 250) == 250

suite "idempotency key (keep-alive-race replay opt-in)":
  proc reqWith(headerName: string): Request =
    var h = initHeaders()
    if headerName.len > 0: h[headerName] = "abc-123"
    Request(verb: POST, headers: h)

  test "no idempotency-key header -> not vouched":
    check not hasIdempotencyKey(reqWith(""))
    check not hasIdempotencyKey(reqWith("content-type"))

  test "an Idempotency-Key header vouches (case-insensitive)":
    check hasIdempotencyKey(reqWith("Idempotency-Key"))
    check hasIdempotencyKey(reqWith("idempotency-key"))

  test "the X-Idempotency-Key variant is also accepted (matches Go)":
    check hasIdempotencyKey(reqWith("X-Idempotency-Key"))

let reset = newException(IOError, "")           # the ways in which a submitted request ends
let race = newException(KeepAliveRaceError, "")
let refused = newException(UnprocessedError, "")

proc fallsBack(req: Request, submitted: bool, e: ref CatchableError = reset): bool =
  mayFallBackFromH3(req, submitted, e, isReplayable(req))

suite "HTTP/3 fall-back discipline (#378)":
  proc plain(verb: HttpVerb): Request =
    Request(verb: verb, headers: initHeaders())

  test "a pre-submit QUIC failure falls back for any method":
    # Nothing reached the server (never connected / stream never opened), so even a
    # POST may be sent again over h2/h1.
    check fallsBack(plain(POST), submitted = false)
    check fallsBack(plain(PATCH), submitted = false)
    check fallsBack(plain(GET), submitted = false)

  test "a submitted-then-failed request only falls back when idempotent":
    check fallsBack(plain(GET), submitted = true)
    check fallsBack(plain(PUT), submitted = true)
    check fallsBack(plain(DELETE), submitted = true)
    check not fallsBack(plain(POST), submitted = true)
    check not fallsBack(plain(PATCH), submitted = true)

  test "the streaming-response leg is gated by the verb, not by a request body":
    # `stream`/SSE over h3 submits without a request body, so `isReplayable` is
    # always true there; the gate that matters is the verb. A POST whose h3 stream
    # was reset after `awaitHeaders` must NOT be re-sent over h2/h1, while a GET may.
    var bodyless = plain(POST)
    bodyless.body = ""
    check not fallsBack(bodyless, submitted = true)
    check fallsBack(bodyless, submitted = false)
    check fallsBack(plain(GET), submitted = true)

  test "a request that the server did not process may be sent again whatever its method":
    check fallsBack(plain(POST), submitted = true, refused)
    check fallsBack(plain(GET), submitted = true, refused)
    var once = plain(GET)
    once.noReplay = true
    check not fallsBack(once, submitted = true, refused)
    var pulled = plain(POST)
    pulled.bodyStream = proc(): string = ""
    check not fallsBack(pulled, submitted = true, refused)

  test "an Idempotency-Key lets any method go again after a lost connection (#658)":
    var keyed = plain(POST)
    keyed.headers["Idempotency-Key"] = "1"
    check fallsBack(keyed, submitted = true, race)
    check not fallsBack(plain(POST), submitted = true, race)
    check not fallsBack(keyed, submitted = true, reset)      # as over h2
    var pulled = keyed
    pulled.bodyStream = proc(): string = ""
    check not fallsBack(pulled, submitted = true, race)
    keyed.noReplay = true
    check not fallsBack(keyed, submitted = true, race)

suite "HTTP/3 fall-back with a streamed upload (#293)":
  proc streamed(verb: HttpVerb): Request =
    var r = Request(verb: verb, headers: initHeaders())
    r.bodyStream = proc(): string = ""
    r.hasStreamedBody = true
    r

  test "a pre-submit failure may still fall back: the producer was never pulled":
    check fallsBack(streamed(PUT), submitted = false)
    check fallsBack(streamed(POST), submitted = false)

  test "a submitted streamed upload never falls back, even when idempotent":
    # The h3 data reader pulls `bodyStream` as soon as the stream is submitted, so
    # the producer may be spent; replaying it over h2/h1 would upload a truncated
    # body. Matches the retry loop / digest / redirect guards.
    check not fallsBack(streamed(PUT), submitted = true)
    check not fallsBack(streamed(GET), submitted = true)

  test "an async producer (hasStreamedBody, no bodyStream) is guarded too":
    var r = Request(verb: PUT, headers: initHeaders())
    r.hasStreamedBody = true
    check not fallsBack(r, submitted = true)
    check fallsBack(r, submitted = false)
