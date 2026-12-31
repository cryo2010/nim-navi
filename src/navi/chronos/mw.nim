## Batteries-included middleware for the chronos client (`import
## navi/chronos/mw`). Shares its implementation with the asyncdispatch and js
## clients via `private/mw_async`. Under `nim js` this entry falls back to the js
## client, matching `navi/chronos` itself.

when defined(js):
  import navi/js
else:
  import navi/chronos
  from navi/backend/chronos import sleep     # which the entry does not export
  import pkg/chronos               # Future / newFuture for the concurrency limiter
include navi/private/mw_async
