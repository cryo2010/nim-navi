## What the h2 mux says became of a request, on asyncdispatch; see h2_outcome_spec.nim.
import unittest
import std/[atomics, importutils, monotimes, strutils, times]
import std/asyncdispatch
from std/nativesockets import SocketHandle
import navi/backend/asyncdispatch as be
import navi/backend/h2mux
import navi/backend/api            # TlsConfig / ProxyTarget
import navi/core/request           # BodyProducer
import navi/core/response
import ./support_h2blocked

const backendName = "asyncdispatch"
privateAccess(be.Conn)
proc socket(conn: be.Conn): SocketHandle = SocketHandle(conn.fd)
proc pause(ms: int): Future[void] = sleepAsync(ms)

include ./h2_outcome_spec
