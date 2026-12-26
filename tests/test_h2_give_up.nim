## h2 streams of abandoned requests, on asyncdispatch; see h2_give_up_spec.nim.
import unittest
import std/[atomics, importutils, monotimes, strutils, times]
import std/asyncdispatch
from std/nativesockets import SocketHandle
import navi/backend/asyncdispatch as be
import navi/backend/h2mux {.all.}
import navi/backend/fairness       # naviFairSliceUs
import navi/backend/api            # TlsConfig / ProxyTarget
import navi/core/cancel
import navi/proto/h2/conn
import ./support_h2peer, ./support_h2blocked

const
  backendName = "asyncdispatch"
  byCancel = false
privateAccess(be.Conn)
proc socket(conn: be.Conn): SocketHandle = SocketHandle(conn.fd)
proc pause(ms: int): Future[void] = sleepAsync(ms)

privateAccess(H2Mux)
include ./h2_give_up_spec
