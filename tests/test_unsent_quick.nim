## The waits of a system whose writes wait for their completion even if there was room
## (Windows). `naviQuickWaitMs` in the .nims file brings that about everywhere.
import unittest
import std/[nativesockets, os]
import navi/backend/unsent

suite "waits of overlapped writes":
  test "a write of no bytes should leave no trace":
    let waits = new(SendWaits)
    for _ in 1 .. 3: endWait(waits, beginWait(waits, 0))
    check waits.waiting == 0
    let wait = beginWait(waits)
    check waits.waiting == 1
    endWait(waits, wait)
    check waits.waiting == 0

  test "a ping that is slow to complete should not renew a reader's limit":
    # An overlapped write waits for its completion even if there was room, on a busy
    # machine for longer than any threshold.
    let fd = osInvalidSocket
    let waits = new(SendWaits)
    var limit = startRead(waits, fd, 200)
    for _ in 1 .. 3:
      let wait = beginWait(waits, 20)
      sleep(80)
      discard limit.expired(waits, fd)       # also in the middle of one
      endWait(waits, wait)
    check limit.expired(waits, fd)
    # Small pieces of an upload do count, once they add up.
    limit = startRead(waits, fd, 200)
    for _ in 1 .. 5:
      let wait = beginWait(waits, 4096)
      sleep(80)
      endWait(waits, wait)
    check not limit.expired(waits, fd)
