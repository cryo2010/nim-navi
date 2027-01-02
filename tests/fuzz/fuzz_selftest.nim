## Not a target: the bugs that selftest.sh plants to check run.sh, one for each way in which
## a target can fail. NAVI_FUZZ_SELFTEST picks the bug.
import std/os
include ./fuzzlib

var kept: seq[string]

fuzzMain:
  if input.len >= 3 and input[1] == 'U' and input[2] == 'G':
    case getEnv("NAVI_FUZZ_SELFTEST")
    of "error": raise newException(IOError, "planted")
    of "defect": doAssert false, "planted"
    of "hang":
      while true: sleep(100)
    of "memory":
      while true:
        kept.add newString(100_000_000)
        zeroMem(addr kept[^1][0], kept[^1].len)  # untouched pages do not count
    of "fast":                                   # in the last round of `deep` only
      when defined(release): doAssert false, "planted"
    else: discard
