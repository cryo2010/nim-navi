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

proc settle(store: CacheStore, ctx: NaviContext) =
  ## Store what the network (or an inner middleware) answered.
  let ex = ctx.exchange
  let sent = ctx.req.asSent(ctx.client.jar, ex)
  let who = identity(ctx.client.config, sent.credentials(ex))
  if ex.redirected:
    # It is the answer of another URL, and what the redirect said about caching is gone.
    store.drop(entryKey(ctx.req, who))
  elif defined(js) and ctx.client.jar.isNil and "cookie" in varyNames(ctx.res):
    store.drop(entryKey(sent, who))       # the browser does not tell which cookies it sent
  else:
    store.storeResponse(sent, ctx.res, who)

proc cache*(store = newCacheStore()): NaviMiddleware =
  ## Serve fresh responses from `store`, revalidate stale ones (If-None-Match /
  ## If-Modified-Since, refreshing on 304), and store cacheable responses. GET/HEAD
  ## only; honors Cache-Control no-store/no-cache/private and Vary. A response is only
  ## reused for the credentials (`Authorization`) it was fetched with, so a middleware
  ## that sets them belongs before this one. The answer to a redirected request is not
  ## stored. Buffered `request()` only -- streamed responses bypass middleware and are
  ## not cached.
  mkMw(ctx):
    let ex = ctx.exchange
    ex.recording = true
    ex.answered = false
    let who = identity(ctx.client.config, ctx.req.credentials(ex))
    let key = entryKey(ctx.req, who)
    var lk = store.lookup(ctx.req.asSent(ctx.client.jar, ex), who)
    if lk.kind == fFresh:
      ctx.res = lk.toResponse                       # short-circuit: no request
    else:
      while true:
        ex.answered = false
        ex.redirected = false
        for (k, v) in lk.revalidationHeaders: ctx.req.headers[k] = v
        try:
          chainNext(ctx)
        except HttpError as e:
          # A 304 to our conditional request is the success case, but navi's
          # throw-on-non-2xx fires first; convert it. Other errors still propagate.
          if lk.kind == fStale and e.response.status == 304: ctx.res = e.response
          else: raise
        finally:
          for (k, _) in lk.revalidationHeaders: ctx.req.headers.del(k)
        if lk.kind != fStale or ctx.res.status != 304: break
        let who = identity(ctx.client.config, ctx.req.credentials(ex))
        if not ex.redirected and
           entryKey(ctx.req.asSent(ctx.client.jar, ex), who) == key:
          ctx.res = lk.refreshed(ctx.res)
          break
        # The 304 came from another URL (or for other credentials), whose validator only
        # looks the same. Ask again, without the condition.
        lk = Lookup(kind: fMiss)
      settle(store, ctx)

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
