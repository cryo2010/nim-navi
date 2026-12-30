## An HTTP/2 peer that stops reading while a request is on its way, so that the client's
## write blocks and the requests after it wait in line. One connection, on its own thread.
## It checks what RFC 9113 5.1 makes a connection error: a DATA or RST_STREAM frame on a
## stream that was never opened.
import std/[atomics, net, os, sets]
import ./support_port
import navi/proto/h2/frame
from std/nativesockets import setSockOptInt
when defined(posix): import std/posix
else:
  import std/winlean
  const
    SO_SNDBUF = 0x1001               # winlean lacks these
    SO_RCVBUF = 0x1002

type
  BlockedEnd* = enum
    beServe         ## reads on after `resume`, and answers what is complete
    beReset         ## resets the connection after `resume`
    beEarly         ## answers in full when it stops reading, then as `beReset`
    beLate          ## answers in full after `resume`, still reading nothing, and resets
                    ## the connection 300 ms later
    beResetStream   ## as `beServe`, but says "late" and resets the stream upon `widenWindow`
    beSlow          ## never stops, but reads slowly, 1.5 MB/s, and answers no PING
    beSilent        ## reads on after `resume`, and answers nothing any more
  BlockedPeer* = object
    streams: int                     ## MAX_CONCURRENT_STREAMS
    how: BlockedEnd
    tunnel: bool                     ## accepts Extended CONNECT, and keeps `runs`

var
  runs*, tunnelBytes*: Atomic[int]   ## which bytes came through a tunnel: a digit from 1
                                     ## for each run of 'a', 'b' .. 'i', and how many bytes
  opened*, resetSeen*, violations*, pings*: Atomic[int]  ## what the current peer has received
  blocked*: Atomic[bool]             ## it has stopped reading
  hungUp*: Atomic[bool]              ## the client has closed the connection
  widen, resumed: Atomic[bool]

const
  preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
  firstWindow = 8 shl 20             # more than any kernel buffers, less than the body
  bigWindow = 1 shl 30

proc widenWindow*() = widen.store(true)
  ## Have the peer grant the rest of the connection's window while it is still not reading.
  ## `beResetStream` ends the stream instead.
proc resume*() = resumed.store(true)

proc smallSendBuffer*(fd: SocketHandle) =
  ## Fix the client's send buffer at a size far below what is framed at a time, so that the
  ## kernel cannot take much from it while the peer does not read.
  setSockOptInt(fd, SOL_SOCKET.int, SO_SNDBUF.int, 16 * 1024)

template untilStuck*(mux: untyped) =
  ## Until a write of `mux` is stuck, which takes a moment after the peer has stopped
  ## reading. On a busy machine one look without progress means little, so it takes some.
  bind blocked, load
  mixin pause                          # (std/posix has one as well)
  for _ in 1 .. 2000:
    if blocked.load: break
    await pause(5)
  doAssert blocked.load
  var taken = -1
  var same = 0
  while same < 5:
    await pause(50)
    let now = mux.takenBytes
    if now == taken: inc same
    else:
      taken = now
      same = 0

proc resetOnClose(c: Socket) =
  when defined(posix):
    var l = TLinger(l_onoff: 1, l_linger: 0)
    discard setsockopt(c.getFd, SOL_SOCKET, SO_LINGER, addr l, SockLen(sizeof l))
  else:
    var l = [1'u16, 0'u16]
    discard setsockopt(c.getFd, SOL_SOCKET.cint, 0x80.cint, addr l, SockLen(sizeof l))

proc serve(arg: BlockedPeer) {.thread.} =
  let listener = listenAnywhere(rcvBuf = 8192)
  var c: Socket
  try:
    listener.accept(c)
    # Again here: macOS lets the buffer of an accepted socket grow all the same. With it
    # and `smallSendBuffer` the kernel holds far less than the client frames at a time, so
    # the client is stuck in the middle of its first piece.
    setSockOptInt(c.getFd, SOL_SOCKET.int, SO_RCVBUF.int, 8192)
    c.send(encodeSettings([(settingsInitialWindowSize, uint32(bigWindow)),
                           (settingsEnableConnectProtocol, 1'u32),
                           (settingsMaxConcurrentStreams, uint32(arg.streams))]) &
           encodeWindowUpdate(0, uint32(firstWindow)), flags = {})
    var pace = startPace()
    proc need(n: int): string =
      while result.len < n:
        let part = c.recv(min(n - result.len, 4096))
        if part.len == 0: raise newException(IOError, "eof")
        result.add part
        if arg.how == beSlow and opened.load > 0: pace.keep(part.len)
    discard need(preface.len)
    var last = '\0'
    var known: HashSet[uint32]
    while true:
      let head = need(9)
      let length = (head[0].int shl 16) or (head[1].int shl 8) or head[2].int
      let (kind, flags) = (head[3].uint8, head[4].uint8)
      let sid = (uint32(head[5].uint8 and 0x7f) shl 24) or (uint32(head[6].uint8) shl 16) or
                (uint32(head[7].uint8) shl 8) or uint32(head[8].uint8)
      let payload = need(length)
      if kind == uint8(ftSettings) and (flags and 1) == 0:
        c.send(encodeSettingsAck(), flags = {})
      elif kind == uint8(ftPing) and (flags and 1) == 0:
        discard pings.fetchAdd(1)
        if not (arg.how == beSlow or arg.how == beSilent and blocked.load):
          c.send(encodePing(payload, ack = true), flags = {})
      elif kind == uint8(ftHeaders):
        known.incl sid
        discard opened.fetchAdd(1)
        if arg.tunnel:
          c.send(encodeHeaders(sid, "\x88", endStream = false, endHeaders = true), flags = {})
      elif kind in {uint8(ftData), uint8(ftRstStream)} and sid notin known:
        discard violations.fetchAdd(1)
      elif kind == uint8(ftRstStream): discard resetSeen.fetchAdd(1)
      if arg.tunnel and kind == uint8(ftData):
        discard tunnelBytes.fetchAdd(length)
        for ch in payload:
          if ch != last:
            last = ch
            runs.store(runs.load * 10 + ord(ch) - ord('a') + 1)
      if arg.how == beSilent and blocked.load: continue
      if kind in {uint8(ftHeaders), uint8(ftData)} and (flags and flagEndStream) != 0:
        c.send(encodeHeaders(sid, "\x88", endStream = true, endHeaders = true), flags = {})
      elif kind == uint8(ftData) and arg.how != beSlow and not blocked.load:
        if arg.how == beEarly:
          c.send(encodeHeaders(sid, "\x88", endStream = false, endHeaders = true) &
                 encodeData(sid, "early", endStream = true), flags = {})
        blocked.store(true)
        var widened = false
        for _ in 1 .. 4000:
          if widen.load and not widened:
            widened = true
            c.send(if arg.how == beResetStream: encodeData(sid, "late", endStream = false) &
                                                  encodeRstStream(sid, errCancel)
                   else: encodeWindowUpdate(0, uint32(bigWindow)), flags = {})
          if resumed.load: break
          sleep(5)
        if arg.how == beLate:
          c.send(encodeHeaders(sid, "\x88", endStream = true, endHeaders = true), flags = {})
          sleep(300)
        if arg.how notin {beServe, beResetStream, beSilent}:
          c.resetOnClose()
          break
  except CatchableError: discard
  if not c.isNil: c.close()
  hungUp.store(true)
  listener.close()

proc startBlocked*(t: var Thread[BlockedPeer], how = beServe, streams = 100,
                   tunnel = false): int =
  for n in [addr opened, addr resetSeen, addr violations, addr pings, addr runs, addr tunnelBytes]:
    n[].store(0)
  for b in [addr blocked, addr hungUp, addr widen, addr resumed]: b[].store(false)
  createThread(t, serve, BlockedPeer(streams: streams, how: how, tunnel: tunnel))
  awaitPort()
