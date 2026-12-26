## Closing a client during a connect, on chronos; see close_connect_spec.nim.
import unittest
import std/[options, strutils]
from std/nativesockets import Domain
import navi/chronos
import navi/backend/chronos as be
import navi/backend/[happyeyeballs, openssl_ctx, tls_store]
import navi/core/response as naviresp
import ./support_tls, ./support_gate

const backendName = "chronos"
proc pause(ms: int) = waitFor sleepAsync(ms.milliseconds)
proc within[T](fut: Future[T], ms: int): bool =
  ## Without `withTimeout`, which would cancel `fut`.
  discard waitFor race(FutureBase(fut), FutureBase(sleepAsync(ms.milliseconds)))
  fut.finished

include ./close_connect_spec
