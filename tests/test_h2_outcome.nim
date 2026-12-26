## What the h2 mux says became of a request, on asyncdispatch; see h2_outcome_spec.nim.
import unittest
import std/[atomics, strutils]
import std/asyncdispatch
import navi/backend/asyncdispatch as be
import navi/backend/h2mux
import navi/backend/api            # TlsConfig / ProxyTarget
import navi/core/request           # BodyProducer
import navi/core/response
import ./support_h2blocked

const backendName = "asyncdispatch"
proc pause(ms: int): Future[void] = sleepAsync(ms)

include ./h2_outcome_spec
