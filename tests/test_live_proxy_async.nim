## A changed proxy on asyncdispatch; see live_proxy_spec.nim.
import unittest
import std/[os, strutils]
import navi/asyncdispatch
import ./support_heads

const backendName = "asyncdispatch"
template sync(x: untyped): untyped = waitFor x

include ./live_proxy_spec
