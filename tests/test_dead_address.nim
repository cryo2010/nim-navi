## Failing connects on the sync client; see dead_address_spec.nim.
import unittest
import std/[monotimes, nativesockets, net, strutils]
from std/times import inMilliseconds
import navi

const backendName = "sync"
template sync(x: untyped): untyped = x

include ./dead_address_spec
