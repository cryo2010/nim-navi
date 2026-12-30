## A changed proxy on chronos; see live_proxy_spec.nim.
import unittest
import std/[os, strutils]
import navi/chronos
import ./support_heads

const backendName = "chronos"
template sync(x: untyped): untyped = waitFor x

include ./live_proxy_spec
