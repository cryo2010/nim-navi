---
description: "Abort requests with a CancelToken."
---

# Cancellation

Pass a `CancelToken` to a request to be able to abort it. A cancelled request raises
`RequestCancelledError` and sends nothing more.

```nim
import navi/asyncdispatch

proc main() {.async.} =
  let api = newNavi()
  let token = newCancelToken()
  let pending = api.get("https://slow.example", cancel = token)

  await sleepAsync(500)
  token.cancel()             # from a timer, a middleware or another task

  try:
    discard await pending
  except RequestCancelledError:
    echo "cancelled"

waitFor main()
```

- **One token can cover several requests.** `cancel()` aborts them all.
- **It covers a stream after it has opened.** Reading the body of a [`stream()`](/guide/downloads) or an
  [`sse()`](/guide/server-sent-events) then raises `RequestCancelledError` too.
- **A [middleware](/guide/middleware) cannot undo it.** The call ends with `RequestCancelledError` even if one
  catches that and answers in its place or tries again.
- **On the sync client it is cooperative.** navi checks the token between attempts and cannot interrupt a
  read that is blocked in the system. Use [`timeouts.read`](/guide/timeouts) for that.
