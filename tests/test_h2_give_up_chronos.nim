## h2 streams of abandoned requests, on chronos; see h2_give_up_spec.nim.
import unittest
import std/[atomics, importutils, monotimes, strutils, times]
import pkg/chronos
from std/nativesockets import SocketHandle
import navi/backend/chronos as be
import navi/backend/h2mux_chronos {.all.}
import navi/backend/fairness       # naviFairSliceUs
import navi/backend/api            # TlsConfig / ProxyTarget
import navi/core/cancel
import navi/proto/h2/conn
import ./support_h2peer, ./support_h2blocked

const
  backendName = "chronos"
  byCancel = true
privateAccess(be.Conn)
proc socket(conn: be.Conn): SocketHandle = SocketHandle(conn.transport.fd)
proc pause(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))

privateAccess(H2Mux)
include ./h2_give_up_spec
