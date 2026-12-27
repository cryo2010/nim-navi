## Raising an error that a handle remembers, again and again; see
## navi/private/remembered.
import unittest
import std/importutils
import navi/core/response
import navi/private/remembered

type Unknown = object of IOError

proc fail(e: ref CatchableError) {.noinline.} = raise e.again

suite "a remembered error":
  test "its trace should not grow with every raise":
    let kept = newException(IOError, "gone")
    var sizes: seq[int]
    for i in 1 .. 500:
      try: kept.fail()
      except IOError as e:
        check e == kept
        if i in [2, 500]: sizes.add e.getStackTraceEntries.len
    check sizes[0] > 0
    check sizes[1] < 100         # in a release build it may grow a little at first

  test "raising it while it is handled should not link it to itself":
    privateAccess(Exception)
    let kept: ref CatchableError = newException(TimeoutError, "too late")
    for _ in 1 .. 3:
      try: kept.fail()
      except TimeoutError:
        try: kept.fail()
        except TimeoutError as again:
          check again.msg == "too late"
          try: kept.fail()
          except TimeoutError as third: check third.msg == "too late"
    check kept.up == nil
    check getCurrentException() == nil

  test "an error of the caller's own type should keep it":
    let kept: ref CatchableError = newException(Unknown, "mine")
    var seen = 0
    try: kept.fail()
    except CatchableError:
      try: kept.fail()
      except Unknown: inc seen
    check seen == 1
