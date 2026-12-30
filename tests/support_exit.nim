## Threads for the connections of a server that runs until the process ends. OpenSSL frees
## what they use when the process exits, and a run whose last connection was still open
## crashed now and then after its last test. So the exit waits for them.
import std/[atomics, locks, monotimes, os, times]
from std/net import nil       # sets OpenSSL up: exit handlers run last in, first out

type
  Served = object
    next: ptr Served
    done: Atomic[bool]
    join: proc(s: ptr Served) {.nimcall, gcsafe, raises: [].}
  ServedOf[T] = object
    base: Served                ## first, as `Served` is what the list links
    run: proc(arg: T) {.nimcall, gcsafe.}
    arg: T
    thread: Thread[ptr ServedOf[T]]

const patienceMs = 10_000       ## for all that are left at the exit

var
  guard: Lock
  served {.guard: guard.}: ptr Served
  leaving {.guard: guard.}: bool

initLock(guard)

proc serve[T](s: ptr ServedOf[T]) {.thread.} =
  s.run(s.arg)
  s.base.done.store(true)

proc startServing*[T](run: proc(arg: T) {.nimcall, gcsafe.}, arg: T) =
  ## Run `run(arg)` on a thread of its own, unless the process is exiting. `arg` is plain
  ## data.
  let s = create(ServedOf[T])
  s.run = run
  s.arg = arg
  s.base.join = proc(b: ptr Served) {.nimcall, gcsafe, raises: [].} =
    joinThread(cast[ptr ServedOf[T]](b).thread)
  withLock guard:
    if leaving: return
    createThread(s.thread, serve[T], s)
    s.base.next = served
    served = addr s.base

proc finishServing() {.noconv.} =
  let giveUp = getMonoTime() + initDuration(milliseconds = patienceMs)
  var s: ptr Served
  withLock guard:
    leaving = true
    s = served
  while s != nil:
    while not s.done.load:
      if getMonoTime() >= giveUp: return
      sleep(1)
    s.join(s)                   # the end of a thread is OpenSSL's business too
    s = s.next

proc atexit(run: proc() {.noconv.}): cint {.importc, header: "<stdlib.h>".}
discard atexit(finishServing)
