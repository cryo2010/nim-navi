---
description: "Automatic retries: what is retried, the backoff, and how to send a request at most once."
---

# Retries

navi retries requests that hit a transient failure: a network error, or one of the statuses 408, 413, 429,
500, 502, 503 and 504. It makes up to two more attempts with capped exponential backoff, and honors
`Retry-After` in seconds or as an HTTP date.

Only idempotent verbs are retried by default: `GET`, `HEAD`, `PUT`, `DELETE` and `OPTIONS`.

## Changing the policy

```nim
api.config.retry.limit = 5                 # attempts after the first; 0 disables retries
api.config.retry.methods = {GET, HEAD}     # the only verbs that are retried
api.config.retry.statuses = @[429, 503]    # statuses that trigger a retry
api.config.retry.maxDelay = 30_000         # longest wait between attempts, in ms
```

An `Idempotency-Key` header does not make `limit` apply to another verb. To have such a `POST` retried, add
`POST` to `methods`.

`maxDelay` also clamps `Retry-After`, so a server cannot park the client for hours. With 0 there is no wait at
all.

To give up on a slow attempt and try again, set [`timeouts.attempt`](/guide/timeouts#per-attempt).

## Replays on a broken connection

There is one more case, which `limit` does not cover. A server may close an idle pooled connection at the
very moment navi sends a request on it. navi then sends the request again on a fresh connection, at once
and without telling you, if that is safe:

- the method is idempotent, or
- the request carries an `Idempotency-Key`, or
- the server proved that it did not process the request: an HTTP/2 or HTTP/3 stream it refused, or one that
  its GOAWAY leaves out. That allows it for any method, up to twice per attempt, and also for a request
  on a connection that is new.

If that does not help either, the request fails with the error of the last try, such as
`UnprocessedError`, whose message says why. This holds for `request()` and `stream()` on every protocol.
Once any part of a response has arrived, an interim one included, only `limit` allows another attempt.
The same goes for a request that timed out: a slow server is not a closed connection.

## At most once

A caller that has to account for each attempt, such as a gateway or a load generator, turns both off:

```nim
api.config.retry.noReplay = true   # a request that fails without an answer raises
api.config.retry.limit = 0         # and no status is retried either
```

`noReplay` rules out every re-send after an error, whatever `limit` is: the server may have acted on the request. That
includes a connection that cannot be opened and an expired `timeouts.attempt`. A status listed in `retry.statuses` is
an answer, so it is still retried up to `limit` times. With both settings each request is sent at most once.

Redirects and digest challenges are still answered with a new request. A request that finds no HTTP/3
connection still goes to HTTP/2 or HTTP/1.1, since nothing has been sent by then.
