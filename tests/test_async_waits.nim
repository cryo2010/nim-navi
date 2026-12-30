## How the asyncdispatch backend waits for a socket. Windows has no readiness
## notifications: std's `addRead` and `addWrite` build them from one event per socket,
## so a TLS write lost the read its notifications, and the end of a wait whose connection
## was closed took the registration of whatever socket had the number by then.
import unittest
import std/[atomics, heapqueue, importutils, nativesockets, net, os, sequtils]
from std/openssl import SSL_shutdown
import navi/backend/asyncdispatch as be
import navi/backend/[fairness, openssl_ctx]
import ./support_port, ./support_tls
when defined(windows):
  from std/winlean import shutdown, Handle, getCurrentProcess, closeHandle, DWORD, WINBOOL
  proc getProcessHandleCount(process: Handle, count: ptr DWORD): WINBOOL
    {.stdcall, importc: "GetProcessHandleCount", dynlib: "kernel32".}
else:
  from std/posix import shutdown, fcntl, F_DUPFD

privateAccess(be.Conn)         # for the number of its socket

const
  patienceMs = 20_000
  rcvBuf = 1 shl 14          ## of the peer, so that a client's write parks early
  big = 32 shl 20            ## more than any pair of socket buffers takes

type
  Step = enum
    stGo                     ## no step to take
    stSay                    ## send `amount` bytes
    stRead                   ## read `amount` bytes
    stReadAndSay             ## read `amount` bytes, sending one after every `sayEvery`
    stFin                    ## say nothing more, but go on reading when told to
    stFinish                 ## hang up, and end

  StepCtx = object
    tls: bool
    cert, key: string
    step: ptr Atomic[int]
    amount, got: ptr Atomic[int]
    accepted: ptr Atomic[bool]

  StepPeer = ref object
    ## A peer that does one thing at a time, when told to.
    port: int
    tls: bool
    step, amount, got: Atomic[int]
    accepted: Atomic[bool]   ## the thread opens and closes no more sockets of its own
    done: bool
    thread: Thread[StepCtx]

const sayEvery = 1 shl 16

var running: seq[StepPeer]     # the threads use their peer's memory, whatever happens

proc serveSteps(ctx: StepCtx) {.thread.} =
  {.cast(gcsafe).}:
    # Before the port is known: a test that ends early takes the files with it.
    let tls = if ctx.tls: newContext(verifyMode = CVerifyNone, certFile = ctx.cert,
                                     keyFile = ctx.key)
              else: nil
    let listener = listenAnywhere(rcvBuf)
    var client: Socket
    listener.accept(client)
    listener.close()
    ctx.accepted[].store(true)
    var buf = newString(sayEvery)
    var byte = '.'
    try:
      if ctx.tls: tls.wrapConnectedSocket(client, handshakeAsServer)
      while true:
        let step = Step(ctx.step[].exchange(stGo.ord))
        case step
        of stGo: os.sleep(1)
        of stSay: discard client.send(addr buf[0], ctx.amount[].load)
        of stRead, stReadAndSay:
          var left = ctx.amount[].load
          var unsaid = 0
          while left > 0:
            let n = client.recv(addr buf[0], min(left, buf.len))
            if n <= 0: break
            left -= n
            discard ctx.got[].fetchAdd(n)
            unsaid += n
            if step == stReadAndSay and unsaid >= sayEvery:
              unsaid -= sayEvery
              discard client.send(addr byte, 1)
        of stFin:
          if ctx.tls: discard SSL_shutdown(client.sslHandle)      # a close_notify
          discard shutdown(client.getFd, 1)
        of stFinish: break
    except CatchableError: discard             # the client left; the test counts bytes
    # Without a close_notify, and with bytes unread that makes it a reset.
    client.getFd.close()
    if tls != nil: tls.destroyContext()

proc startSteps(tls = true): StepPeer =
  result = StepPeer(tls: tls)
  running.add result
  let pki = testPki()
  createThread(result.thread, serveSteps, StepCtx(tls: tls, cert: pki.path("valid"),
    key: pki.dir / "leaf.key", step: addr result.step, amount: addr result.amount,
    got: addr result.got, accepted: addr result.accepted))
  result.port = awaitPort()

proc tell(peer: StepPeer, step: Step, amount = 1) =
  for _ in 1 .. patienceMs:                # it may not have seen the last one yet
    if peer.step.load == stGo.ord: break
    os.sleep(1)
  peer.amount.store(amount)
  peer.step.store(step.ord)

proc finish(peer: StepPeer) =
  peer.step.store(stFinish.ord)
  joinThread(peer.thread)
  peer.done = true
  when defined(windows): discard closeHandle(peer.thread.handle)   # Nim leaves it open

proc dial(peer: StepPeer): Conn =
  var cfg = defaultTls()
  cfg.caFile = testPki().path("ca")
  waitFor be.connect("127.0.0.1", peer.port, peer.tls, cfg, ProxyTarget())

proc taking(peer: StepPeer, conn: Conn): SocketHandle =
  ## Close `conn`, and give its number to a new connection to `peer`, without a turn of the
  ## event loop. Windows cannot be told which number to use.
  when defined(windows):
    conn.closeSync()
    result = net.dial("127.0.0.1", Port(peer.port)).getFd
  else:
    let next = net.dial("127.0.0.1", Port(peer.port)).getFd
    for _ in 1 .. patienceMs:              # until no thread can take the number first
      if running.allIt(it.done or it.accepted.load): break
      os.sleep(1)
    result = conn.fd.SocketHandle
    conn.closeSync()
    # (fails if the number is not free, where `dup2` would take it from its owner)
    let got = fcntl(next, F_DUPFD, result.cint)
    doAssert got == result.cint, "the number " & $result.cint & " is in use"
    next.close()

proc pause(ms: int) = waitFor sleepAsync(ms)
proc within[T](fut: Future[T], ms = patienceMs): bool = waitFor be.withinMs(fut, ms)

proc observe[T](fut: Future[T]) =
  ## Give up on `fut`: whatever becomes of it is nobody's error.
  fut.addCallback(proc() {.gcsafe.} =
    if fut.failed: discard fut.error)

proc reuse(number: AsyncFD): seq[AsyncFD] =
  ## New sockets, until one has the number of the closed one; it is the last.
  for _ in 1 .. 64:
    result.add createAsyncNativeSocket(Domain.AF_INET, SOCK_STREAM, IPPROTO_TCP)
    if result[^1] == number: return

proc registered(fd: AsyncFD): bool = getGlobalDispatcher().contains(fd)

proc turnsWhile(ms: int): int =
  ## How often the event loop turns in `ms`, not counting the turns for timers that an
  ## earlier `within` left behind: std cannot cancel them, so with `--loop-in-process`
  ## those of one round of this file end in the middle of the next.
  let over = sleepAsync(ms)
  while not over.finished:
    let timers = getGlobalDispatcher().timers.len
    poll()
    if getGlobalDispatcher().timers.len >= timers: inc result

proc handles(): int =
  when defined(windows):
    var n: DWORD
    doAssert getProcessHandleCount(getCurrentProcess(), addr n) != 0
    result = n.int

proc exchange(conn: Conn, peer: StepPeer, amount: int): int =
  ## Write `amount` bytes and read what the peer says to them: how much that was.
  let write = conn.sendAll(newString(amount))
  peer.tell(stReadAndSay, amount)
  while result < amount div sayEvery:
    let read = conn.recvSome()
    if not within(read): return
    result += waitFor(read).len
  if not within(write): result = -1

suite "waits on a connection, asyncdispatch":
  test "a wait that ends after its connection was closed should leave the next socket alone":
    for (tls, writing) in [(true, false), (true, true), (false, false), (false, true)]:
      var reused = 0
      for _ in 1 .. 10:
        let peer = startSteps(tls)
        let conn = peer.dial()
        let number = conn.fd
        var write: Future[void]
        if writing:
          write = conn.sendAll(newString(big))
          write.observe()
          pause(50)
          check not write.finished
        else:
          check waitFor(conn.recvWithin(50)).timedOut   # its read stays parked
        # The wait's end is now on its way, and this thread does not look at it before
        # the connection is closed and its number given to another socket.
        peer.finish()
        os.sleep(50)
        conn.closeSync()
        let sockets = reuse(number)
        if sockets[^1] == number: inc reused
        pause(100)
        for fd in sockets:
          check fd.registered
          closeSocket(fd)
        if writing: check within(write, 5000)
      echo "  ", (if tls: "TLS " else: "plain "), (if writing: "write" else: "read"),
           ": number reused ", reused, "/10"
      check reused > 0

  test "a read that waits for its turn should not take the bytes of the next socket":
    for tls in [false, true]:
      let peer = startSteps(tls)
      let conn = peer.dial()
      os.sleep(naviFairSliceUs div 1000 + 1)     # the slice is spent: it yields first
      let read = conn.recvSome()
      check not read.finished
      let other = startSteps(tls = false)
      let next = other.taking(conn)
      next.setBlocking(false)
      register(next.AsyncFD)
      other.tell(stSay, 5)
      os.sleep(50)
      check within(read, 5000)
      check read.failed and read.error of IOError
      let bytes = recv(next.AsyncFD, 100)
      check within(bytes, 5000)
      check bytes.finished and bytes.read.len == 5
      closeSocket(next.AsyncFD)
      peer.finish()
      other.finish()

  test "a read should go on while a write is parked, and after it":
    let peer = startSteps()
    let conn = peer.dial()
    let first = conn.recvSome()
    let write = conn.sendAll(newString(big))
    pause(200)
    check not first.finished
    check not write.finished
    peer.tell(stSay)
    check within(first, 5000)
    check not write.finished
    let second = conn.recvSome()
    pause(50)
    peer.tell(stRead, big)
    check within(write)
    peer.tell(stSay)
    check within(second, 5000)
    waitFor conn.close()
    peer.finish()
    check peer.got.load == big

  test "every wait of a long two way exchange should end":
    for tls in [true, false]:
      let peer = startSteps(tls)
      let conn = peer.dial()
      check conn.exchange(peer, big) == big div sayEvery
      waitFor conn.close()
      peer.finish()
      check peer.got.load == big

  test "a parked write should learn that the peer is gone":
    let peer = startSteps()
    let conn = peer.dial()
    let write = conn.sendAll(newString(big))
    write.observe()
    pause(100)
    check not write.finished
    peer.finish()
    check within(write, 5000)
    check write.failed
    waitFor conn.close()

  test "closing a connection should end the read and the write parked on it":
    let peer = startSteps()
    let conn = peer.dial()
    let read = conn.recvSome()
    let write = conn.sendAll(newString(big))
    read.observe()
    write.observe()
    pause(100)
    check not read.finished
    check not write.finished
    waitFor conn.close()
    check within(read, 1000)
    check within(write, 1000)
    peer.finish()

  test "a parked wait should neither get lost nor keep the event loop busy":
    # Nor does it get lost when the peer has nothing more to say, which makes no room
    # for a write but is an event of its own to epoll.
    type Reading = enum rNone, rUntilTheEnd, rBefore
    for tls in [true, false]:
      for reading in Reading:                  # beside the write
        checkpoint "tls " & $tls & ", " & $reading
        let peer = startSteps(tls)
        let conn = peer.dial()
        let write = conn.sendAll(newString(big))
        pause(200)
        check not write.finished
        check turnsWhile(300) < 100
        if reading == rBefore:
          let read = conn.recvSome()
          pause(20)
          peer.tell(stSay)
          check within(read, 5000)
        let ending = if reading == rUntilTheEnd: conn.recvSome() else: nil
        pause(20)
        peer.tell(stFin)
        pause(100)
        check not write.finished
        check turnsWhile(300) < 100
        if reading == rUntilTheEnd: check ending.finished
        peer.tell(stRead, big)
        check within(write, 10_000)
        for _ in 1 .. 1000:        # a close with something unread cuts off what is left
          if peer.got.load == big: break
          pause(5)
        check peer.got.load == big
        waitFor conn.close()
        peer.finish()

  test "waits should leave nothing behind":
    proc round(tls: bool) =
      let peer = startSteps(tls)
      let conn = peer.dial()
      check conn.exchange(peer, big div 4) == big div 4 div sayEvery
      for _ in 1 .. 10:                        # reads that park, whatever the timing
        let read = conn.recvSome()
        peer.tell(stSay, 4096)
        check within(read)
      let read = conn.recvSome()               # one of each that `close` ends
      let write = conn.sendAll(newString(big div 4))
      read.observe()
      write.observe()
      pause(20)
      waitFor conn.close()
      peer.finish()
      check read.finished
      check write.finished
    proc memory(): int =
      pause(1200)                              # until the timers of `within` are gone
      GC_fullCollect()
      getOccupiedMem()
    for tls in [true, false]:
      for _ in 1 .. 3: round(tls)
      let (before, open) = (memory(), handles())
      for _ in 1 .. 10: round(tls)             # over 1000 waits
      let grown = memory() - before
      echo "  ", (if tls: "TLS" else: "plain"), ": memory ", grown, ", handles ",
           handles() - open
      check grown < 40_000
      check handles() - open < 5
