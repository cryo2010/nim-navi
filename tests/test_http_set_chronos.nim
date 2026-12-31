## The protocols in `config.http` on chronos; see http_set_spec.nim.
import unittest
import std/strutils
import navi/chronos
import ./[support_heads, support_tls]

const backendName = "chronos"
template sync(x: untyped): untyped = waitFor x

include ./http_set_spec
