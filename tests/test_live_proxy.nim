## A changed proxy on the sync client; see live_proxy_spec.nim.
import unittest
import std/[os, strutils]
import navi
import ./support_heads

const backendName = "sync"
template sync(x: untyped): untyped = x

include ./live_proxy_spec
