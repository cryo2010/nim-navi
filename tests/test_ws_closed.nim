## The sync client after its own close: ws_closed_spec.nim.
import unittest
import std/[os, strutils]
import navi
from navi/proto/ws import Opcode
import ./support_heirs
import ./support_tls
import ./support_ws

const backendName = "sync"
template scenario(body: untyped) =
  template await(x: untyped): untyped = x
  body

include ./ws_closed_spec
