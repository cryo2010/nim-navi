## Slow peers and abandoned requests, on asyncdispatch; see give_up_spec.nim.
import unittest
import std/[importutils, monotimes, net, options, os, strutils]
from std/times import inMilliseconds
import navi/asyncdispatch
from navi/asyncdispatch {.all.} import newUpload, nextChunk, stop, StreamSource
import navi/backend/api             # ProxyTarget
import navi/backend/asyncdispatch as be
import navi/core/[cancel, request]
import navi/core/response as naviresp
import ./support_gate, ./support_late, ./support_port, ./support_reader

const backendName = "asyncdispatch"
proc pause(ms: int) = waitFor sleepAsync(ms)
proc within[T](fut: Future[T], ms: int): bool = waitFor withinMs(fut, ms)

privateAccess(StreamSource)
include ./give_up_spec
