## A free port for a test peer on its own thread: the kernel picks one and the thread
## that starts the peer waits for it, so any number of suites can run at once.
import std/[net, nativesockets, os, atomics, monotimes, times]
when defined(windows):
  from std/winlean import shutdown
  const SO_RCVBUF = 0x1002      # not in std/winlean
else:
  from std/posix import SO_RCVBUF, SHUT_WR, shutdown

  proc cutWrites*(port: int) =
    ## Have every further write fail on the connection that this process has made from
    ## `port`, as once the peer has closed it. What has arrived can still be read.
    for fd in 0 ..< 1024:
      let at = try: getLocalAddr(SocketHandle(fd), AF_INET)[1].int
               except OSError: 0
      if at == port: discard shutdown(SocketHandle(fd), SHUT_WR)

export shutdown

var published: Atomic[int]     # peers are started one at a time, from the test's thread

proc listenAnywhere*(rcvBuf = 0): Socket =
  ## On the peer's thread: an unbuffered listener on a free loopback port. (127.0.0.1
  ## because sandboxes reject the wildcard; unbuffered because a buffered recv batches
  ## reads and stalls frame exchanges.) `rcvBuf` sets the receive buffer of the
  ## connections, for a peer that is to be seen not to read.
  result = newSocket(buffered = false)
  if rcvBuf > 0: setSockOptInt(result.getFd, SOL_SOCKET.int, SO_RCVBUF.int, rcvBuf)
  result.bindAddr(Port(0), "127.0.0.1")
  result.listen()
  published.store(result.getLocalAddr()[1].int)

proc awaitPort*(): int =
  ## On the starting thread, right after `createThread`.
  while true:
    result = published.exchange(0)
    if result != 0: return
    sleep(1)

proc hangUp*(fd: SocketHandle, patienceMs = 10_000) =
  ## End a connection like a server that means the client to get all it was sent: say
  ## nothing more, and read what still comes until the client has left as well. A plain
  ## close with something unread, or that arrives later (an answer to our SETTINGS), is
  ## a reset, and that takes with it whatever the client has not read yet.
  discard shutdown(fd, 1)                     # SHUT_WR, SD_SEND
  var buf: array[4096, char]
  while true:
    var fds = @[fd]
    if selectRead(fds, patienceMs) <= 0: break
    if recv(fd, addr buf[0], buf.len.cint, 0) <= 0: break
  fd.close()

type Pace* = object
  ## Reads at a steady rate by the clock. A `sleep` after each piece would not do: on a busy
  ## machine each can take many times as long as it was asked to.
  start: MonoTime
  bytes: int

proc startPace*(): Pace = Pace(start: getMonoTime())

proc keep*(p: var Pace, n: int, perMs = 1500) =
  ## Having read `n` more bytes, wait for as long as that is ahead of `perMs`.
  p.bytes += n
  let ahead = p.bytes div perMs - (getMonoTime() - p.start).inMilliseconds.int
  if ahead > 0: sleep(ahead)

proc say*(client: Socket, data: string) =
  ## Send all of `data` to a client that may have left: the next read tells. std's `send`
  ## without flags never returns for one, as it ignores the failure and tries again.
  try: client.send(data, flags = {})
  except OSError: discard
