## Failing connects on the sync client; see dead_address_spec.nim.
import unittest
import std/[nativesockets, net, strutils]
import navi

const backendName = "sync"
template sync(x: untyped): untyped = x

include ./dead_address_spec
