## What the connection pool stores: a backend transport plus, for HTTP/2, the
## persistent connection state that must be reused alongside it.

import ../proto/h2/conn

type
  PooledConn*[C] = object
    transport*: C
    h2*: H2Conn   ## nil for HTTP/1.1; the shared h2 connection for HTTP/2

proc quietIdle*[C](pc: PooledConn[C]): bool {.nimcall, gcsafe, raises: [].} =
  ## The pool's `QuietTest`. An http/2 connection passes as it is: its frames name the
  ## stream they belong to, and the server may send some (a PING, SETTINGS) at any time.
  mixin quiet
  pc.h2 != nil or pc.transport.quiet()
