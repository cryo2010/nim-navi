# Shared middleware factories, `include`d by private/mw_sync (the sync client) and
# private/mw_async (the asyncdispatch / chronos / js async trio). Each includer
# defines two seam templates before the include, so cache / bearer / basic can be written
# once here regardless of backend:
#
#   mkMw(ctx, body)   assign `body` to `result` as a NaviMiddleware proc literal
#                     (sync: a plain `proc(ctx)`; async: a `proc(ctx) {.async.}`)
#   chainNext(ctx)    invoke the next middleware (sync: `ctx.next()`; async:
#                     `await ctx.next()`)
#
# The includers keep what genuinely differs between backends: how `rateLimit` waits, and
# `concurrencyLimit` (a no-op on the serial sync client, a FIFO queue on the native async
# backends, absent on js).
#
# Not a standalone module -- do not `nim check` this file directly; it is compiled
# as part of navi/mw.nim and each navi/<backend>/mw.nim.

import std/base64
import navi/private/mw/httpcache
export httpcache.CacheStore, httpcache.newCacheStore

proc settle(store: CacheStore, ctx: NaviContext, fetch: Fetch, hasBody: bool) =
  ## Store what the network (or an inner middleware) answered.
  let ex = ctx.exchange
  let sent = ctx.req.asSent(ctx.client.jar, ex)
  let who = identity(ctx.client.config, sent.credentials(ex))
  if ex.redirected:
    # It is the answer of another URL, and what the redirect said about caching is gone.
    store.drop(entryKey(ctx.req, who))
  elif store.overtaken(fetch):
    discard
  elif not hasBody:
    store.drop(entryKey(sent, who))       # the sink has the body, or a part of it
  elif defined(js) and ctx.client.jar.isNil and "cookie" in varyNames(ctx.res):
    store.drop(entryKey(sent, who))       # the browser does not tell which cookies it sent
  else:
    store.storeResponse(sent, ctx.res, who, began = fetch.at)

proc settleUnsafe(store: CacheStore, ctx: NaviContext, target: Url) =
  ## Invalidate what an unsafe request changed: the targets it had, unless the answer was
  ## an error, and what the response names.
  let ex = ctx.exchange
  for url in ex.changed: store.invalidate(url)
  if ex.redirected or ctx.res.status in 200 .. 399:
    store.invalidate(target)
    let final = if ex.answered: ex.url else: ctx.req.url
    store.invalidate(final)
    store.invalidateNamed(final, ctx.res)

proc checkServed(ctx: NaviContext) =
  ## For a response from the store, what the engine does for one from the network.
  enforceMaxResponse(ctx.res, ctx.client.config.maxResponseBytes)
  if ctx.client.config.wantsThrow and not ctx.res.ok:
    raise (ref HttpError)(msg: $ctx.req.verb & " " & $ctx.req.url & " -> " &
                               $ctx.res.status & " " & ctx.res.reason,
                          response: ctx.res)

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
    ex.recording = true
    ex.answered = false
    ex.changed.setLen 0
    let target = ctx.req.url
    let safe = ctx.req.verb.isSafe
    let cacheable = isCacheableRequest(ctx.req)
    var lk = Lookup(kind: fMiss)
    var key: string
    if cacheable:
      let who = identity(ctx.client.config, ctx.req.credentials(ex))
      key = entryKey(ctx.req, who)
      lk = store.lookup(ctx.req.asSent(ctx.client.jar, ex), who)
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
        for (k, v) in lk.revalidationHeaders: ctx.req.headers[k] = v
        try:
          chainNext(ctx)
        except HttpError as e:
          # navi's throw-on-non-2xx fires first; the answer counts all the same.
          failure = e
          ctx.res = e.response
        except CatchableError:
          # The server may have done it nevertheless.
          if not safe: store.invalidate(target)
          raise
        finally:
          for (k, _) in lk.revalidationHeaders: ctx.req.headers.del(k)
        if lk.kind != fStale or ctx.res.status != 304: break
        let who = identity(ctx.client.config, ctx.req.credentials(ex))
        if not ex.redirected and
           entryKey(ctx.req.asSent(ctx.client.jar, ex), who) == key:
          ctx.res = lk.refreshed(ctx.res)
          confirmed = true
          failure = nil
          break
        # The 304 came from another URL (or for other credentials), whose validator only
        # looks the same. Ask again, without the condition.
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
