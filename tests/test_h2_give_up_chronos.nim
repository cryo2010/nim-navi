## h2 streams of abandoned requests, on chronos; see h2_give_up_spec.nim.
import unittest
import std/[atomics, monotimes, strutils, times]
import pkg/chronos
import navi/backend/chronos as be
import navi/backend/h2mux_chronos {.all.}
import navi/backend/fairness       # naviFairSliceUs
import navi/backend/api            # TlsConfig / ProxyTarget
import navi/core/cancel
import ./support_h2peer, ./support_h2blocked

const
  backendName = "chronos"
  byCancel = true
proc pause(ms: int): Future[void] = sleepAsync(chronos.milliseconds(ms))

include ./h2_give_up_spec
