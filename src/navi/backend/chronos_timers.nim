## Bounded waits on chronos that leave no long-lived timer behind.
##
## chronos cannot take a timer out of its heap: a cancelled one stays there, without its
## callback, until it is due. A read or a send under `timeouts.read = 30_000` that takes
## 1 ms would keep an entry for 30 s, and there is one for every message. So a long limit
## is waited for in slices, as on asyncdispatch (see `withinMs` there).

import pkg/chronos
import ./timing

proc withinMs*[T](fut: Future[T], ms: int): Future[bool] {.async.} =
  ## Whether `fut` ends within `ms`. It is left running if not, or if the caller is
  ## cancelled.
  let ends = Moment.now() + ms.milliseconds
  while not fut.finished:
    let left = ends - Moment.now()
    if left <= ZeroDuration: return false
    discard await withTimeout(fut.join(), min(left, naviTimerSliceMs.milliseconds))
  return true
