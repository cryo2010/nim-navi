## What one read of the asyncdispatch TLS transport takes: every record that is already
## there, and never the end of the stream together with data. A server that flushes small
## messages (SSE events) puts each in a TLS record of its own, and next to busy transfers
## each read costs a turn of the event loop, so one record per read held such a stream to
## one message per turn (~770 events/s in the mixed h1 stress cell, where chronos did
## 17000). The end of the stream is met by the same loop now, behind the data, and has to
## be kept for the next read: OpenSSL reports a fatal error only once.
import unittest
import std/[atomics, nativesockets, net, os]
import navi/asyncdispatch
import navi/backend/asyncdispatch as be
import navi/backend/api
import ./support_port, ./support_tls
from std/openssl import SSL_shutdown
when defined(windows): from std/winlean import shutdown
else: from std/posix import shutdown

const
  records = 200
  record = "data: event\n\n"

type
  Ending = enum
    enOpen          ## stays open
    enNotify        ## a close_notify
    enCut           ## a bare FIN, without one
    enGarbage       ## bytes that are no TLS record

  PeerCtx = object
    said, done: ptr Atomic[bool]
    ending: Ending
    cert, key: string

proc servePeer(ctx: PeerCtx) {.thread.} =
  {.cast(gcsafe).}:
    # Before the port is known: a test that ends early takes the files with it.
    let tls = newContext(verifyMode = CVerifyNone, certFile = ctx.cert, keyFile = ctx.key)
    let listener = listenAnywhere()
    var client: Socket
    listener.accept(client)
    listener.close()
    client.setSockOpt(OptNoDelay, true, level = IPPROTO_TCP.cint)   # or the last ones wait
    try:
      tls.wrapConnectedSocket(client, handshakeAsServer)
      var hello = ""
      discard client.recv(hello, 1)
      for _ in 1 .. records: client.send(record, flags = {})      # one record each
      case ctx.ending
      of enOpen: discard
      of enNotify: discard SSL_shutdown(client.sslHandle)
      of enCut: discard shutdown(client.getFd, 1)      # SHUT_WR, SD_SEND
      of enGarbage:
        let raw = newSocket(client.getFd, buffered = false)
        raw.send("this is not a TLS record, whatever it is", flags = {})
    except CatchableError: discard
    ctx.said[].store(true)
    while not ctx.done[].load: os.sleep(5)
    client.getFd.close()
    tls.destroyContext()

type Seen = object
  largest: int              ## the length of the longest read
  data: string              ## all that came before the end
  quiet: bool               ## what the pool is told once all the data is out
  failures: int             ## how many of the two reads at the end raised
  cleanBefore, cleanAfter: bool

proc look(ending: Ending): Seen =
  var said, done: Atomic[bool]
  let pki = testPki()
  var thread: Thread[PeerCtx]
  createThread(thread, servePeer, PeerCtx(said: addr said, done: addr done,
    ending: ending, cert: pki.path("valid"), key: pki.dir / "leaf.key"))
  let port = awaitPort()
  proc run(port: int, said: ptr Atomic[bool]): Future[Seen] {.async.} =
    var cfg = defaultTls()
    cfg.caFile = testPki().path("ca")
    let c = await be.connect("127.0.0.1", port, true, cfg, ProxyTarget())
    await be.sendAll(c, "x")
    while not said[].load: await sleepAsync(5)
    await sleepAsync(50)                    # loopback, but let it all arrive
    # More than one read is allowed: a slow machine can use up the fairness slice.
    while result.data.len < records * record.len:
      let read = be.recvSome(c)
      doAssert await be.withinMs(read, 5000), "the data never came"
      let chunk = await read
      doAssert chunk.len > 0, "the stream ended before its data"
      result.largest = max(result.largest, chunk.len)
      result.data.add chunk
    if ending != enGarbage: result.quiet = be.quiet(c)
    result.cleanBefore = be.closedCleanly(c)
    if ending != enOpen:
      # Twice: an end that is asked for again is still the end, not a wait.
      for _ in 1 .. 2:
        let read = be.recvSome(c)
        doAssert await be.withinMs(read, 5000), "the read after the end never finished"
        if read.failed:
          discard read.readError()
          inc result.failures
        else: result.data.add read.read()
    result.cleanAfter = be.closedCleanly(c)
    # Not before the reads: it peeks, and would use up the error meant for them.
    if ending == enGarbage: result.quiet = be.quiet(c)
    await be.close(c)
  try: result = waitFor run(port, addr said)
  finally:
    done.store(true)
    joinThread(thread)

suite "TLS records per read (asyncdispatch)":
  var all = ""
  for _ in 1 .. records: all.add record

  test "one read takes the records that are there, not just the first":
    let seen = look(enOpen)
    check seen.largest > record.len
    # But not all 200: the readers of many busy connections can resume in one turn of the
    # event loop, and each would hold it for a whole fairness slice.
    check seen.largest <= maxRecordsPerRead * record.len
    check (seen.data == all)
    check seen.quiet

  test "a close_notify behind the data ends the next read":
    let seen = look(enNotify)
    check (seen.data == all)
    check seen.failures == 0
    check not seen.quiet               # not one for the pool to hand out
    check seen.cleanAfter

  test "a stream cut behind the data does not lose it, and is not a clean end":
    let seen = look(enCut)
    check (seen.data == all)
    check seen.cleanBefore             # nothing was reported yet
    check seen.failures == 2 or not seen.cleanAfter
    check not seen.quiet

  test "a protocol error behind the data is raised by every later read":
    let seen = look(enGarbage)
    check (seen.data == all)
    check seen.failures == 2
    check not seen.quiet
