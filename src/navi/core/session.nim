## What the connection pool stores: a backend transport plus, for HTTP/2, the
## persistent connection state that must be reused alongside it.

import ../proto/h2/conn

type
  PooledConn*[C] = object
    transport*: C
    h2*: H2Conn   ## nil for HTTP/1.1; the shared h2 connection for HTTP/2

proc quietIdle*[C](pc: PooledConn[C]): bool {.nimcall, gcsafe, raises: [].} =
  ## The pool's `QuietTest` where it holds http/1.1 only (on the async clients, whose h2
  ## connections have a reader task each).
  mixin quiet
  pc.transport.quiet()

proc usableIdle*[C](pc: PooledConn[C]): bool {.nimcall, gcsafe, raises: [].} =
  ## The `QuietTest` of the sync client, which pools http/2 connections as well. On one of
  ## those the server may send frames at any time and nobody reads them meanwhile, so this
  ## takes in what has arrived (a PING, SETTINGS, a GOAWAY) and sends the answers, without
  ## ever waiting. False if the connection is over, or takes no more requests.
  mixin quiet, tryRecv, trySend
  if pc.h2 == nil: return pc.transport.quiet()
  try:
    for _ in 0 ..< 64:                 # a server that never stops is not worth keeping
      let (blocked, data) = pc.transport.tryRecv()
      if blocked: return pc.h2.canReuse and pc.h2.maxConcurrentStreams > 0
      if data.len == 0: return false
      let answer = pc.h2.feed(data)
      if not pc.h2.canReuse: return false
      var off = 0
      while off < answer.len:
        let n = pc.transport.trySend(answer, off)
        if n == 0: return false
        off += n
  except CatchableError: discard
