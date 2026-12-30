## Silent name servers on the sync client; see dns_spec.nim.
import unittest
when defined(posix) and compileOption("threads"):
  import std/[importutils, locks, monotimes, posix, strutils]
  from std/times import initDuration, inMilliseconds, `-`
  import navi
  import ./[support_heads, support_hops]
  import navi/backend/resolver {.all.}
  const backendName = "sync"
  template sync(x: untyped): untyped = x

  include ./dns_spec
