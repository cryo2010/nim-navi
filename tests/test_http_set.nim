## The protocols in `config.http` on the sync client; see http_set_spec.nim.
import unittest
import std/strutils
import navi
import ./[support_heads, support_tls]

const backendName = "sync"
template sync(x: untyped): untyped = x

include ./http_set_spec
