## Silent name servers on the sync client; see dns_spec.nim.
import unittest
when defined(posix) and compileOption("threads"):
  import std/[posix, strutils]
  import navi
  import ./support_heads
  from navi/backend/resolver import lookUp
  const backendName = "sync"
  template sync(x: untyped): untyped = x

  include ./dns_spec
