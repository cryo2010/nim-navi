## The protocols in `config.http` on asyncdispatch; see http_set_spec.nim.
import unittest
import std/strutils
import navi/asyncdispatch
import ./[support_heads, support_tls]

const backendName = "asyncdispatch"
template sync(x: untyped): untyped = waitFor x

include ./http_set_spec
