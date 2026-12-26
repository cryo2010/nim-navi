## What the h2 mux says became of a request, on chronos; see h2_outcome_spec.nim.
import unittest
import std/[atomics, importutils, monotimes, strutils, times]
import pkg/chronos
from std/nativesockets import SocketHandle
import navi/backend/chronos as be
import navi/backend/h2mux_chronos
import navi/backend/api            # TlsConfig / ProxyTarget
import navi/core/request           # BodyProducer
import navi/core/response
import ./support_h2blocked

const backendName = "chronos"
privateAccess(be.Conn)
proc socket(conn: be.Conn): SocketHandle = SocketHandle(conn.transport.fd)
proc pause(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))

include ./h2_outcome_spec
