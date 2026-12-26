## Closing a client during a connect, on asyncdispatch; see close_connect_spec.nim.
import unittest
import std/[options, strutils]
from std/nativesockets import Domain
import navi/asyncdispatch
import navi/backend/asyncdispatch as be
import navi/backend/[happyeyeballs, openssl_ctx, tls_store]
import navi/core/cancel
import navi/core/response as naviresp
import ./support_tls, ./support_gate

const backendName = "asyncdispatch"
proc pause(ms: int) = waitFor sleepAsync(ms)
proc within[T](fut: Future[T], ms: int): bool = waitFor be.withinMs(fut, ms)

include ./close_connect_spec
