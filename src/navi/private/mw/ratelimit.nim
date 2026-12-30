## Backend-agnostic rate-limiting core: a token bucket. Pure state + arithmetic, no
## async: the sync and async middleware factories both drive it and wait with their own
## `sleep`. A token is only ever taken by a request that is about to be sent. A request
## that has to wait takes none, so one that gives up owes nothing.

import std/[times, math]

const
  timerSlack = 0.25   ## seconds by which a timer may be late without lowering the rate
  maxWaitMs = 60_000  ## the caller asks again, so a very low rate cannot overflow

type
  TokenBucket* = ref object
    ratePerSec: float   ## sustained rate (tokens added per second)
    burst: float        ## bucket capacity (max tokens available at once)
    tokens: float       ## current tokens
    last: float         ## epoch seconds of the last refill

proc newTokenBucket*(perSec: float, burst = 0): TokenBucket =
  ## `perSec` sustained requests/second; `burst` (default = ceil(perSec), min 1)
  ## is how many may go at once after an idle period.
  let cap = if burst > 0: burst.float else: max(1.0, ceil(perSec))
  TokenBucket(ratePerSec: perSec, burst: cap, tokens: cap, last: epochTime())

proc take*(b: TokenBucket, waited = false, now = epochTime()): int =
  ## Take a token for a request that is sent now, and return 0. If there is none,
  ## return the milliseconds until there is one; the caller waits and asks again. One
  ## caller at a time: `waited` says that this one did, and it is not to lose what was
  ## added while its timer was late.
  if not (b.ratePerSec > 0): return 0     # unlimited
  let cap = if waited: b.burst + b.ratePerSec * timerSlack else: b.burst
  # The clock may be set back.
  b.tokens = min(cap, b.tokens + max(0.0, now - b.last) * b.ratePerSec)
  b.last = now
  if b.tokens >= 1.0 - 1e-6:
    b.tokens -= 1.0
    return 0
  int(ceil(min((1.0 - b.tokens) / b.ratePerSec * 1000.0, float(maxWaitMs))))
