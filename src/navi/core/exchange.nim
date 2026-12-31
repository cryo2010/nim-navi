## What a request's middleware and the code that sends the request tell each other.
##
## A middleware sees the request it hands on, and the response. That is too little for
## `mw.cache`, which has to know the request as it was sent (the jar's cookies included)
## and whether a redirect was followed, and for the waits of `mw.rateLimit` and
## `mw.concurrencyLimit`, which have to end when the request is given up. One `Exchange`
## belongs to each `NaviContext`, and `next` puts it on the `Request`. Without middleware
## there is none.

import ./headers, ./url, ./response, ./cancel

type
  Exchange* = ref object
    toSink*: bool               ## the response body goes to the caller's sink
    cancel*: CancelToken        ## trips when nobody waits for the request any more; may
                                ## be nil. On chronos the code is cancelled as well, and
                                ## on js the call has a scope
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

proc newExchange*(cancel: CancelToken, toSink = false): Exchange =
  Exchange(cancel: cancel, toSink: toSink)
