---
description: "Wrap requests with middleware: tracing, auth, caching, rate limits and your own steps."
---

# Middleware

Middleware wraps a request like the layers of an onion. A step receives a `NaviContext`, calls `next` to
run the rest of the chain, and can change the request before that and the response after it.

::: code-group

```nim [sync]
proc timing(ctx: NaviContext) =
  let start = epochTime()
  ctx.next()
  echo ctx.req.verb, " ", ctx.res.status, " in ", epochTime() - start, " s"

api.config.middleware = @[NaviMiddleware(timing)]
```

```nim [async]
proc timing(ctx: NaviContext): Future[void] {.async.} =
  let start = epochTime()
  await ctx.next()
  echo ctx.req.verb, " ", ctx.res.status, " in ", epochTime() - start, " s"

api.config.middleware = @[NaviMiddleware(timing)]
```

:::

The context has three things to work with: `ctx.req`, `ctx.res` (set by `next`) and `ctx.client`.
`middleware[0]` is the outermost layer.

The async form is the same on `navi/asyncdispatch`, `navi/chronos` and `navi/js`, so one source works on all
three.

## Included middleware

navi ships some ready-made steps. Import them from the module that matches your client:

| Client | Middleware |
| --- | --- |
| `import navi` | `import navi/mw` |
| `import navi/asyncdispatch` | `import navi/asyncdispatch/mw` |
| `import navi/chronos` | `import navi/chronos/mw` |
| `import navi/js` | `import navi/js/mw` |

```nim
import navi
import navi/mw

let api = newNavi()
api.config.middleware = @[
  mw.cache(),                  # RFC 9111 response cache, in memory
  mw.rateLimit(perSec = 10),   # token-bucket throttle
]
```

| Step | What it does |
| --- | --- |
| `cache(store = newCacheStore())` | Serves fresh GET and HEAD responses from memory and revalidates stale ones with `If-None-Match` or `If-Modified-Since`. Honors `Cache-Control` (on the request too), `Expires`, `Age` and `Vary`, and drops what is stored for a URL after a successful PUT, POST, PATCH or DELETE to it. Pass one `store` to several clients to share it. |
| `rateLimit(perSec, burst = 0)` | A token bucket. Over budget, a request waits its turn. If that comes after `timeouts.total`, it raises `TimeoutError` without using any of the budget. `burst` defaults to `perSec`, rounded up. |
| `concurrencyLimit(maxInFlight)` | Caps the requests in flight. For the native async clients: it does nothing on the sync client, and `navi/js` does not have it. |
| `bearer(token)`, `basic(user, pass)` | Set the `Authorization` header. |

The cache is limited to 64 MiB and 10,000 responses, and drops the least recently used ones. A response over
a quarter of the size is not stored. Set other limits on the store:

```nim
mw.cache(newCacheStore(maxBytes = 16 * 1024 * 1024, maxEntries = 1000))
```

If the server varies its answers (`Vary`), a URL has room for 16 of them, and the one stored first goes for
the next.

The answer to a request that was redirected is not stored.

Do not share a store between users that only a client certificate, or a cookie or header that the server does
not name in `Vary`, tells apart.

::: tip Order matters
The first step is the outermost. With `cache` before `rateLimit`, a cache hit never reaches the limiter and
does not count against the budget. Steps that set credentials, such as `bearer`, belong before `cache`: a
response is only reused for the `Authorization` it was fetched with.
:::

## Writing your own

### With settings

Middleware are closures, so a factory can capture its settings:

```nim
proc apiKey(key: string): NaviMiddleware =
  result = proc(ctx: NaviContext) =
    ctx.req.headers["x-api-key"] = key
    ctx.next()

api.config.middleware = @[apiKey("secret")]
```

### Short-circuiting

Set `ctx.res` and do not call `next`, and nothing goes over the wire. This is how a cache or a mock works:

```nim
proc mock(ctx: NaviContext) =
  if ctx.req.url.path == "/health":
    ctx.res = initResponse(200, "OK", "HTTP/1.1", initHeaders(), "healthy")
  else:
    ctx.next()
```

### Awaiting

On the async clients a step can await its own work:

```nim
proc refreshToken(ctx: NaviContext): Future[void] {.async.} =
  ctx.req.headers["authorization"] = "Bearer " & await fetchToken()
  await ctx.next()
```

## What it covers

- A step runs **once per call**. It wraps the built-in retries and redirects, so to act on each attempt, do
  the retrying in a middleware of your own: each `next()` runs all the steps after it again. Wait for one `next()`
  before you call another. Several at a time are not supported, since they share the `ctx`.
- Once [`timeouts.total`](/guide/timeouts) is up or the call was [cancelled](/guide/cancellation), `next()` only
  raises, and the call ends with that error even if a step catches it and sets `ctx.res`. A loop that goes on after
  every error is ended too, if it catches `CatchableError` and not every `Exception`. On the async clients the call
  does not wait for a step that is still busy by then. chronos has no way to end such a loop: it is left behind,
  asleep, and keeps a few kilobytes and the client in memory, so give a loop an end there.
- It wraps `request()` and the verb procs. It does not apply to `stream()`, `sse()` or `websocket()`, so
  streamed responses are not cached. Neither is a response that goes to a [sink](/guide/downloads), but a hit
  is given to it.
- With middleware configured, [`parallel()`](/guide/http2-and-http3#parallel-on-the-sync-client) runs its
  requests one by one.
