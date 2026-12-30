## What a request's middleware and the code that sends the request tell each other.
##
## A middleware sees the request it hands on, and the response. That is too little for
## `mw.cache`, which has to know the request as it was sent (the jar's cookies included)
## and whether a redirect was followed, and for `mw.rateLimit`, whose wait has to end with
## the request. One `Exchange` belongs to each `NaviContext`, and `next` puts it on the
## `Request`. Without middleware there is none.

import ./headers, ./url, ./response, ./cancel
when not defined(js):
  import std/[monotimes, times]

type
  Exchange* = ref object
    toSink*: bool               ## the response body goes to the caller's sink
    cancel*: CancelToken        ## trips when nobody waits for the request any more; may
                                ## be nil. On chronos the code is cancelled instead
    when defined(js): began: float
    else: began: MonoTime
    answered*: bool             ## a response came from the network, and not from a
                                ## middleware
    redirected*: bool           ## a redirect was followed on the way to it
    url*: Url                   ## where the last request went, the one that got the
                                ## response if there is one
    headers*: Headers           ## its header fields as they were sent
    authorization*: seq[string] ## the caller's credentials, without a digest answer
    error*: ref HttpError       ## what the response was raised as, if it was; an
                                ## `HttpError` of a request that a middleware makes on
                                ## its own is another one
    changed*: seq[Url]          ## targets of unsafe requests that led to a redirect

when defined(js):
  # `std/monotimes` wants `window`, which Node does not have.
  proc nowMs(): float {.importjs: "performance.now()".}

proc newExchange*(cancel: CancelToken, toSink = false): Exchange =
  result = Exchange(cancel: cancel, toSink: toSink)
  when defined(js): result.began = nowMs()
  else: result.began = getMonoTime()

proc timedOut*(totalMs: int): ref TimeoutError =
  newException(TimeoutError, "navi: request timed out after " & $totalMs & " ms")

proc remainingMs*(e: Exchange, totalMs: int): int =
  ## What is left of `timeouts.total` since the request began, 0 for no limit. Raises
  ## `TimeoutError` when nothing is.
  if totalMs <= 0: return 0
  when defined(js):
    result = totalMs - int(min(nowMs() - e.began, float(totalMs)))
  else:
    result = totalMs - int(min((getMonoTime() - e.began).inMilliseconds, int64(totalMs)))
  if result <= 0: raise timedOut(totalMs)
