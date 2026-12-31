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

  test "a documented type should stay what it is while it is handled (#656)":
    for kept in [(ref CatchableError)(newException(KeepAliveRaceError, "lost")),
                 newException(UnprocessedError, "refused"),
                 newException(HeaderTooLargeError, "large"),
                 newException(ResponseTooLargeError, "larger")]:
      let name = $kept.name
      try: kept.fail()
      except CatchableError:
        try: kept.fail()
        except CatchableError as e: check $e.name == name

  test "an error of the caller's own type should keep it, but be linked in no cycle":
    # One that is raised while it is handled, with another between them, was its own
    # grandparent. It stayed the current exception, and the next look never ended.
    privateAccess(Exception)
    let system = newException(OSError, "no route")
    system.errorCode = 65
    for kept in [(ref CatchableError)(newException(Unknown, "mine")), system]:
      let name = $kept.name
      for nested in [false, true]:
        var seen: seq[string]
        proc again() =
          try: kept.fail()
          except CatchableError as e:
            seen.add $e.name & " " & e.msg
            check e.parent == kept
            if e of OSError: check (ref OSError)(e).errorCode == 65
        try: kept.fail()
        except CatchableError as e:
          check e == kept
          if nested:
            try: raise newException(ValueError, "the fallback failed")
            except ValueError: again()
          else: again()
        check seen == @[(if name == "OSError": name else: "IOError") & " " & kept.msg]
        check getCurrentException() == nil
        try: (ref CatchableError)(newException(IOError, "another")).fail()
        except IOError as e: check e.msg == "another"

  test "a cycle that the caller has made should not hang it":
    let kept: ref CatchableError = newException(IOError, "gone")
    let other: ref CatchableError = newException(IOError, "another")
    var got = ""
    try: kept.fail()
    except IOError:
      try: raise newException(ValueError, "the fallback failed")
      except ValueError:
        try: raise kept
        except IOError:
          try: other.fail()
          except IOError as e: got = e.msg
    check got == "another"
