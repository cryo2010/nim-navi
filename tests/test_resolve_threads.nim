## `resolveAddrs` next to another thread that formats addresses, which is what `accept`
## does: on macOS the two shared a static buffer, and a connect was handed
## "[inet_ntoa error]", or the other thread's address, in place of its own.
import unittest
import std/[atomics, nativesockets]
import navi/backend/happyeyeballs
import navi/backend/chronos {.all.} as chronosBackend

var stop: Atomic[bool]
proc formatOthers() {.thread.} =
  let other = getAddrInfo("10.20.30.40", Port(1), AF_INET)
  while not stop.load: discard getAddrString(other.ai_addr)
  freeAddrInfo(other)

suite "address resolution and threads":
  test "a resolved address is not another thread's":
    var t: Thread[void]
    createThread(t, formatOthers)
    var wrong: seq[string]
    for _ in 0 ..< 20_000:
      let got = resolveAddrs("127.0.0.1", 80)
      if got != @["127.0.0.1"]: wrong.add got
    stop.store true
    joinThread(t)
    checkpoint "wrong: " & $wrong.len & (if wrong.len > 0: ", first " & wrong[0] else: "")
    check wrong.len == 0

suite "the addresses that are tried":
  test "a host with very many should only be tried on the first ones, of both families":
    var many: seq[string]
    for i in 1 .. 200: many.add "10.0.0." & $i
    for i in 1 .. 200: many.add "fd00::" & $i
    var expected: seq[string]
    for i in 1 .. heMaxAddresses div 2: expected.add ["10.0.0." & $i, "fd00::" & $i]
    check interleaveFamilies(many) == expected
    var addresses: seq[TransportAddress]
    for ip in many: addresses.add initTAddress(ip, Port(1))
    var tried: seq[TransportAddress]
    for ip in expected: tried.add initTAddress(ip, Port(1))
    check interleaveTAddr(addresses) == tried
