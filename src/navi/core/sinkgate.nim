## The response-sink delivery gate.
##
## A gated response sink (`request(..., sink = ...)`) must receive only the body of
## the FINAL surfaced response: never a redirect hop, a digest 401 challenge, a
## retryable status, or a body that will be thrown as an `HttpError`. The engine
## decides whether to stream a body to the sink at the drain site (after the
## headers, before the body), where it cannot yet see the policy layer's later
## decisions (follow this redirect? retry this status? throw this non-2xx?).
##
## `SinkGate` carries those decisions down to the drain site. The policy loops
## (`followRedirects`, `performRequest`, `maybeDigest`) fill its fields per hop /
## per attempt before each `run`, and the drain site calls `wantsDelivery` to ask
## "is this response certain to be surfaced normally?" -- delivering to the sink
## only when the answer is yes.
##
## It is a `ref object`, not a closure, deliberately: the policy loops are templates
## expanded into BOTH a sync proc and `{.async.}` procs, so a captured closure would
## have a backend-specific type. A plain ref shared by reference needs zero capture
## and threads through every backend identically.
##
## The gate is a streaming OPTIMIZATION and may be conservative: a false negative
## (it declines to stream a body that turns out to be the final one) is corrected by
## the one-shot fallback in `performRequest`, which delivers a buffered final body to
## the sink. A false positive (it streams a body that later turns out NOT to be
## final) would be a correctness bug, so `wantsDelivery` errs toward `false`.
##
## With or without a sink, the gate also tells the drain site which responses are only
## passed through (`superseded`): nobody gets to see such a body, so a server that never
## ends one must not hold the request (#631).

import ./headers, ./request, ./response, ./redirect, ./retry, ./cancel, ./digest

const
  maxDiscardBytes* = 32 * 1024
  discardMs* = 250
    ## How much of a body that nobody wants is read, and for how long, to spare the
    ## connection (http/1.1) or a reset (h2, h3). Then it is dropped.

type
  SinkGate* = ref object
    ## Per-request delivery state, filled by the policy loops and read at the drain
    ## site via `wantsDelivery`. A single instance lives for the whole request; the
    ## loops overwrite the hop/attempt-varying fields before each `run`.
    attempt*: int              ## retry attempt index (performRequest, per attempt)
    retryReplayable*: bool     ## the request body may be replayed (retry mirror)
    retryVerb*: HttpVerb       ## the verb the retry policy tests
    policy*: RetryPolicy       ## the retry policy in force
    ends*: RetryDeadline       ## of the whole call: no retry after that
    hops*: int                 ## redirect hops taken so far (followRedirects)
    redirectLimit*: int        ## the configured redirect limit
    hopReplayable*: bool       ## the current hop's request body may be replayed
                               ## (so a non-replayable body-preserving hop IS
                               ## surfaced -- see `hopVerb`)
    hopVerb*: HttpVerb         ## the current hop's request method, which decides
                               ## whether the hop would carry the body forward
                               ## (`preservesBody`: 307/308 always, 301/302 on a
                               ## GET/HEAD that is never rewritten)
    digestReady*: bool         ## a digest 401 challenge could still be answered on
                               ## this hop (so its 401 body must not be delivered)
    wantsThrow*: bool          ## throwHttpErrors is on (a non-2xx will be thrown)
    http*: set[HttpVersion]    ## the requested protocol set (for protocolAllowed)
    fed*: bool                 ## the sink has been fed at least once; set by the
                               ## wrapped sink before its first delivery. Read by the
                               ## replay guards: a half-delivered body must never be
                               ## re-issued, so once fed, every retry/replay point
                               ## raises instead of retrying.
    abort*: CancelToken        ## `Request.abort` of the attempt under way: a request
                               ## that was given up delivers nothing more to the sink

proc newSinkGate*(): SinkGate = SinkGate()

proc orNew*(g: SinkGate): SinkGate = (if g.isNil: newSinkGate() else: g)

proc followed(g: SinkGate, status: int, headers: Headers): bool =
  ## Whether `followRedirects` follows the response. It breaks on a hop that would carry the
  ## body forward (`preservesBody`) if this hop's request is NOT replayable.
  shouldFollowRedirect(status, g.hops, g.redirectLimit, headers.get("location")) and
    (g.hopReplayable or not preservesBody(status, g.hopVerb))

proc digested(g: SinkGate, status: int, headers: Headers): bool =
  ## Whether the response is a digest challenge that may be answered.
  g.digestReady and status == 401 and
    bestChallenge(headers.getAll("www-authenticate")).isSome

proc supersedes(g: SinkGate, head: Response): bool =
  ## Whether another request is certain to follow the response with this status and these
  ## headers, so that its body is of no use to anybody: a redirect that is followed, a
  ## digest challenge that is answered, a status that is retried in the time there is.
  if g.followed(head.status, head.headers) or
     g.hopReplayable and g.digested(head.status, head.headers): return true
  shouldRetryAfterResponse(g.attempt, head.status, g.retryReplayable, g.retryVerb,
                           g.policy) and
    backoffWithinDeadline(g.ends, discardMs + backoffMs(g.attempt + 1, head, g.policy)) >= 0

proc mayRepeat(g: SinkGate, status: int): bool =
  g != nil and (status in 300 .. 399 or status == 401 or status in g.policy.statuses)

template superseded*(g: SinkGate, status: int, head: untyped): bool =
  ## `supersedes`, with a `head` that is evaluated only for a status that can be.
  bind mayRepeat, supersedes
  mayRepeat(g, status) and supersedes(g, head)

proc passed*(head: sink Response): Response =
  ## A `superseded` response, without its body.
  result = head
  result.body = ""
  result.bodyTruncated = true

proc wantsDelivery*(g: SinkGate, httpVersion: string, status: int,
                    headers: Headers): bool =
  ## Whether the response with this `httpVersion`/`status`/`headers` is certain to be
  ## surfaced to the caller normally, so its body may stream to the sink. Returns
  ## `false` (do not deliver) whenever the policy layer will instead follow, retry,
  ## digest-replay, or throw it:
  ##   * the protocol is not allowed (enforceProtocol will throw);
  ##   * it is a redirect that will be followed (a redirect that would carry a
  ##     NON-replayable body forward is the exception: `followRedirects` breaks on
  ##     it, so it is surfaced and IS delivered);
  ##   * a digest challenge that will be answered (401 with a usable challenge while
  ##     digest is still armed for this hop);
  ##   * a retryable status with attempts remaining;
  ##   * a non-2xx that throwHttpErrors will raise.
  if not protocolAllowed(g.http, httpVersion):
    return false
  if g.followed(status, headers) or g.digested(status, headers): return false
  if shouldRetryAfterResponse(g.attempt, status, g.retryReplayable, g.retryVerb,
                              g.policy):
    return false
  if g.wantsThrow and not (status >= 200 and status < 300):
    return false
  true
