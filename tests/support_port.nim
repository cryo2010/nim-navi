## A free port for a test peer on its own thread: the kernel picks one and the thread
## that starts the peer waits for it, so any number of suites can run at once.
import std/[net, os, atomics]

var published: Atomic[int]     # peers are started one at a time, from the test's thread

proc listenAnywhere*(): Socket =
  ## On the peer's thread: an unbuffered listener on a free loopback port. (127.0.0.1
  ## because sandboxes reject the wildcard; unbuffered because a buffered recv batches
  ## reads and stalls frame exchanges.)
  result = newSocket(buffered = false)
  result.bindAddr(Port(0), "127.0.0.1")
  result.listen()
  published.store(result.getLocalAddr()[1].int)

proc awaitPort*(): int =
  ## On the starting thread, right after `createThread`.
  while true:
    result = published.exchange(0)
    if result != 0: return
    sleep(1)
