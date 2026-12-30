# Shared middleware factories, `include`d by private/mw_sync (the sync client) and
# private/mw_async (the asyncdispatch / chronos / js async trio). Each includer
# defines these seam templates before the include, so cache / bearer / basic can be written
# once here regardless of backend:
#
#   mkMw(ctx, body)   assign `body` to `result` as a NaviMiddleware proc literal
#                     (sync: a plain `proc(ctx)`; async: a `proc(ctx) {.async.}`)
#   chainNext(ctx)    invoke the next middleware (sync: `ctx.next()`; async:
#                     `await ctx.next()`)
#   onGiveUp(ctx, h)  run the `CancelHook` h when the caller stops waiting for the request
#                     while its code goes on; the result is for `forget(ctx, id)`
#
# The includers keep what genuinely differs between backends: how `rateLimit` waits, and
# `concurrencyLimit` (a no-op on the serial sync client, a FIFO queue on the native async
# backends, absent on js).
#
# Not a standalone module -- do not `nim check` this file directly; it is compiled
# as part of navi/mw.nim and each navi/<backend>/mw.nim.

import std/base64
from navi/core/request import attach, isSafe, raiseHttpError
import navi/private/mw/httpcache
export httpcache.CacheStore, httpcache.newCacheStore

when defined(js):
  from navi/backend/js import runtimeUrl
  privateAccess(Navi)                          # its cookie jar

proc settle(store: CacheStore, ctx: NaviContext, fetch: Fetch, hasBody: bool) =
  ## Store what the network (or an inner middleware) answered.
  let ex = ctx.exchange
  let sent = ctx.req.asSent(ctx.client.jar, ex)
  let who = identity(ctx.client.config, sent)
  if ex.redirected:
    # It is the answer of another URL, and what the redirect said about caching is gone.
    store.drop(entryKey(ctx.req, identity(ctx.client.config, ctx.req)))
  elif store.overtaken(fetch):
    discard
  elif not hasBody:
    store.drop(entryKey(sent, who))       # the sink has the body, or a part of it
  elif defined(js) and ctx.client.jar.isNil and "cookie" in varyNames(ctx.res):
    store.drop(entryKey(sent, who))       # the browser does not tell which cookies it sent
  else:
    store.storeResponse(sent, ctx.res, who, began = fetch.at)

proc invalidateSent(store: CacheStore, ctx: NaviContext, target: Url) =
  ## Drop what is stored for every URL that an unsafe request for `target` went to, and
  ## for what its response names if there is one.
  store.invalidate(target)
  store.invalidate(ctx.req.url)
  store.invalidate(ctx.exchange.url)
  for url in ctx.exchange.changed: store.invalidate(url)
  store.invalidateNamed(if ctx.exchange.answered: ctx.exchange.url else: ctx.req.url, ctx.res)

proc invalidates(store: CacheStore, ctx: NaviContext, target: Url): CancelHook =
  ## For the moment when the caller gives an unsafe request for `target` up. The code
  ## here gets to know later, and the caller may already be asking for the URL again.
  result = proc () {.gcsafe, raises: [].} =
    {.cast(gcsafe), cast(raises: []).}: store.invalidateSent(ctx, target)

proc settleUnsafe(store: CacheStore, ctx: NaviContext, target: Url) =
  ## Invalidate what an unsafe request changed: nothing if the first answer was an error.
  if ctx.exchange.redirected or ctx.res.status in 200 .. 399:
    store.invalidateSent(ctx, target)

proc checkServed(ctx: NaviContext) =
  ## For a response from the store, what the engine does for one from the network.
  enforceMaxResponse(ctx.res, ctx.client.config.maxResponseBytes)
  if ctx.client.config.wantsThrow and not ctx.res.ok:
    ctx.req.attach ctx.exchange
    raiseHttpError(ctx.req, ctx.res)

proc cache*(store = newCacheStore()): NaviMiddleware =
  ## Serve fresh responses from `store`, revalidate stale ones (If-None-Match /
  ## If-Modified-Since, refreshing on 304), and store cacheable responses. GET/HEAD
  ## only; honors Cache-Control in both directions, Age and Vary. A response is only
  ## reused for the credentials (`Authorization`) it was fetched with, so a middleware
  ## that sets them belongs before this one. A successful unsafe request drops what is
  ## stored for its URL. The answer to a redirected request is not stored. `request()`
  ## only: streamed responses bypass middleware. A hit is given to the request's sink, but
  ## a response from the network that went to one is not stored.
  mkMw(ctx):
    let ex = ctx.exchange
    ex.answered = false
    ex.changed.setLen 0
    when defined(js):
      # As it will be sent, so that what is stored for it is found again. One that is not
      # complete yet may be a matter for a later middleware.
      try: ctx.req.url = runtimeUrl(ctx.req.url)
      except UrlError: discard
    let target = ctx.req.url
    ex.url = target
    let safe = ctx.req.verb.isSafe
    let cacheable = isCacheableRequest(ctx.req)
    var lk = Lookup(kind: fMiss)
    var key: string
    if cacheable:
      let asked = ctx.req.asSent(ctx.client.jar, ex)
      let who = identity(ctx.client.config, asked)
      key = entryKey(asked, who)
      lk = store.lookup(asked, who)
    if lk.kind == fFresh:
      ctx.res = lk.toResponse                       # short-circuit: no request
      checkServed(ctx)
    elif onlyIfCached(ctx.req):
      ctx.res = gatewayTimeout()
      checkServed(ctx)
    else:
      let fetch = store.begin(target)
      var failure: ref HttpError
      var confirmed = false       # by a 304
      while true:
        failure = nil
        ex.answered = false
        ex.redirected = false
        ex.error = nil
        for (k, v) in lk.revalidationHeaders: ctx.req.headers[k] = v
        let hook = if safe: 0 else: ctx.onGiveUp(store.invalidates(ctx, target))
        try:
          chainNext(ctx)
        except CatchableError as e:
          failure = ex.error
          if failure.isNil or e != failure:
            # No answer, or a middleware failed after it. The server may have done what
            # was asked nevertheless.
            if not safe: store.invalidateSent(ctx, target)
            raise
          # navi's throw-on-non-2xx: the answer counts all the same.
          ctx.res = failure.response
        finally:
          ctx.forget(hook)
          for (k, _) in lk.revalidationHeaders: ctx.req.headers.del(k)
        if lk.kind != fStale or ctx.res.status != 304: break
        let sent = ctx.req.asSent(ctx.client.jar, ex)
        if not ex.redirected and lk.matches(sent) and
           entryKey(sent, identity(ctx.client.config, sent)) == key:
          ctx.res = lk.refreshed(ctx.res)
          confirmed = true
          failure = nil
          break
        # The 304 is about another URL, or about the page of another user, whose validator
        # only looks the same. Ask again, without the condition.
        lk = Lookup(kind: fMiss)
      if cacheable: settle(store, ctx, fetch, hasBody = confirmed or not ex.toSink)
      if not safe: settleUnsafe(store, ctx, target)
      if failure != nil: raise failure
      if confirmed: checkServed(ctx)

proc bearer*(token: string): NaviMiddleware =
  ## Set `Authorization: Bearer <token>` on every request.
  mkMw(ctx):
    ctx.req.headers["authorization"] = "Bearer " & token
    chainNext(ctx)

proc basic*(user, pass: string): NaviMiddleware =
  ## Set `Authorization: Basic <base64(user:pass)>` on every request.
  let cred = "Basic " & encode(user & ":" & pass)
  mkMw(ctx):
    ctx.req.headers["authorization"] = cred
    chainNext(ctx)
