## Redirect handling: deciding whether to follow and rewriting the request.

import std/strutils
import ./headers, ./url, ./request

proc isRedirect*(status: int): bool =
  status in [301, 302, 303, 307, 308]

proc shouldFollowRedirect*(status, hops, limit: int; location: string): bool =
  ## Whether a completed response should be auto-followed as a redirect: the
  ## redirect limit is enabled and unspent, the status is a redirect, and a
  ## Location was supplied. This is the gate shared by every request path (the
  ## buffered engine, the streaming pull paths, and the parallel batch loop).
  ## A non-replayable streamed body is a separate concern the caller guards before
  ## rewriting (see `preservesBody`); a batch is GET-only and never carries one.
  limit > 0 and hops < limit and isRedirect(status) and location.len > 0

proc dropBody(r: var Request) =
  ## Clear the request body when a redirect rewrites the method to GET; the
  ## trailers and the header fields that describe it belong to the body and go with it.
  ## With a `Content-Length` of the caller's the server would wait for a body.
  r.body = ""
  r.bodyStream = nil
  r.hasStreamedBody = false
  r.trailers = initHeaders()
  for name in ["content-type", "content-length", "content-encoding", "content-language",
               "content-location", "transfer-encoding", "expect", "trailer"]:
    r.headers.del(name)

proc preservesBody*(status: int, verb: HttpVerb): bool =
  ## Whether `redirectRequest` would carry the request body (and with it a streamed
  ## body's producer) forward to the next hop. 307/308 always preserve the method and
  ## body; 303 always drops it; 301/302 drop it only when the method degrades to GET,
  ## so a request that is ALREADY GET/HEAD keeps its body across those too.
  ##
  ## A caller with a non-replayable body (`isReplayable` is false: a `bodyStream`
  ## producer, or an async one flagged by `hasStreamedBody`) must not auto-follow a
  ## hop that preserves it -- the producer was drained by the first attempt and cannot
  ## rewind, so the next hop would upload a truncated body. It surfaces the 3xx to the
  ## caller instead. Hops that drop the body have nothing to replay and are followed
  ## normally (#295).
  case status
  of 303: false
  of 301, 302: verb in {GET, HEAD}
  else: true            # 307/308: method and body preserved verbatim

proc redirectRequest*(req: Request, status: int, location: string;
                      digestAnswered = false): Request =
  ## Build the follow-up request for a redirect response, applying the usual
  ## method rewrites and stripping Authorization when the origin changes. Other header
  ## fields go along, credentials like `X-Api-Key` included: navi cannot tell which are.
  ## Raises `UrlError` when the Location is not an http(s) URL with a host, the same
  ## rejection `buildRequest` applies to a caller's target (#435, #507).
  result = req
  let previousOrigin = req.url.originKey
  result.url = resolve(req.url, location)
  # An absolute Location whose scheme differs from the base's is taken verbatim by RFC
  # 3986 resolution, so `http:///y` off `https://a.test/x` has no host. A Location that
  # only omits the authority under the *same* scheme is relative and inherits the host.
  result.url.requireHttp()
  result.headers.del("cookie") # recomputed from the jar for the new target
  if cmpIgnoreCase(result.url.host, req.url.host) != 0 or result.url.port != req.url.port:
    # A Host set by the caller names the server it was set for. Another one would route by
    # it, or be told an internal name; it gets the Host of its own URL, as with curl.
    result.headers.del("host")
  if result.url.originKey != previousOrigin:
    # Credentials are origin-scoped: never carry them to a different origin.
    # Proxy-Authorization is stripped too -- a redirect can point at a host the
    # proxy reaches directly, so its credentials must not leak downstream.
    result.headers.del("authorization")
    result.headers.del("proxy-authorization")
  if digestAnswered:
    # The Authorization is navi's answer to a digest challenge. It is made of the path, so
    # the next one needs its own, and is challenged for it only if there is none.
    result.headers.del("authorization")
  case status
  of 303:
    # 303 See Other always continues without a body, and with GET, but for a HEAD: that
    # asks for the head of the other resource (RFC 9110 15.4.4).
    if req.verb != HEAD: result.verb = GET
    result.dropBody()
  of 301, 302:
    # A non-idempotent method degrades to GET (matching fetch/browsers). A method that
    # is already GET/HEAD keeps its body, so a streamed one must not reach here at all;
    # `preservesBody` is what keeps the caller from following such a hop (#295).
    if req.verb notin {GET, HEAD}:
      result.verb = GET
      result.dropBody()
  else:
    discard # 307/308 preserve method and body
