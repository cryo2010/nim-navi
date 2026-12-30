## The sync client after its own close: ws_closed_spec.nim.
import unittest
import std/[monotimes, os, sequtils, strutils]
from std/times import inMilliseconds
import navi
from navi/core/response import nil
from navi/proto/ws import Opcode, encodeFrame, closePayload, maxFramePayload
import ./support_heirs
import ./support_tls
import ./support_ws
import ./support_wspeer

const backendName = "sync"
type Future[T] = T
template async(p: untyped): untyped = p
template scenario(body: untyped) =
  template await(x: untyped): untyped = x
  body

include ./ws_closed_spec
include ./ws_empty_spec
include ./ws_wire_spec
