## A peer that decides how, and whether, it reads what the client sends. It runs on its
## own thread with blocking sockets, takes one connection, and says what became of it.
import std/[atomics, net, os, strutils]
import navi/proto/ws
import ./support_port
when defined(posix): import std/posix
else: import std/winlean

type
  ReaderKind* = enum
    rkDeaf      ## reads nothing until `release`, then everything
    rkSlow      ## reads the request at `chunk` bytes per 20 ms, then answers it
    rkWs        ## accepts a WebSocket, then reads and never says anything
    rkWsDeaf    ## accepts a WebSocket, then reads nothing until `release`
    rkWsReset   ## accepts a WebSocket, then resets the connection
  ReaderCtx = object
    kind: ReaderKind
    chunk: int
    reply: string
    accepted, released, finished: ptr Atomic[bool]
    got: ptr Atomic[int]
  ReaderPeer* = ref object
    port*: int
    accepted, released, finished: Atomic[bool]
    got: Atomic[int]
    thread: Thread[ReaderCtx]

var running: seq[ReaderPeer]    # the threads use their peer's memory, whatever happens

proc readHead(c: Socket): string =
  while "\r\n\r\n" notin result:
    let b = c.recv(1)
    if b.len == 0: return ""
    result.add b

proc upgrade(c: Socket) =
  let head = c.readHead()
  var key = ""
  for line in head.splitLines:
    if line.toLowerAscii.startsWith("sec-websocket-key:"):
      key = line.split(':', 1)[1].strip
  c.send("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" &
         "Connection: Upgrade\r\nSec-WebSocket-Accept: " & acceptFor(key) & "\r\n\r\n",
         flags = {})

proc lingerZero(c: Socket) =
  ## `close` then resets the connection.
  when defined(posix):
    var l = TLinger(l_onoff: 1, l_linger: 0)
    discard setsockopt(c.getFd, SOL_SOCKET, SO_LINGER, addr l, SockLen(sizeof l))
  else:
    var l = [1'u16, 0'u16]
    discard setsockopt(c.getFd, SOL_SOCKET.cint, 0x80.cint, addr l, SockLen(sizeof l))

proc serveReader(ctx: ReaderCtx) {.thread.} =
  let listener = listenAnywhere(rcvBuf = if ctx.kind == rkSlow: 8192 else: 0)
  var c: Socket
  try:
    listener.accept(c)
    ctx.accepted[].store(true)
    template drain(size: int, pause: int) =
      while true:
        let part = c.recv(size)
        if part.len == 0: break
        discard ctx.got[].fetchAdd(part.len)
        if pause > 0: sleep(pause)
    template hold() =
      for _ in 1 .. 4000:
        if ctx.released[].load: break
        sleep(5)
    case ctx.kind
    of rkDeaf:
      hold()
      drain(1 shl 16, 0)
    of rkSlow:
      let head = c.readHead()
      var left = 0
      for line in head.splitLines:
        if line.toLowerAscii.startsWith("content-length:"):
          left = parseInt(line.split(':', 1)[1].strip)
      while left > 0:
        let part = c.recv(min(left, ctx.chunk))
        if part.len == 0: break
        left -= part.len
        discard ctx.got[].fetchAdd(part.len)
        sleep(20)
      c.send(ctx.reply, flags = {})
      drain(4096, 0)
    of rkWs:
      c.upgrade()
      drain(4096, 0)
    of rkWsDeaf:
      c.upgrade()
      hold()
      drain(1 shl 16, 0)
    of rkWsReset:
      c.upgrade()
      hold()
      c.lingerZero()
  except CatchableError: discard
  if not c.isNil: c.close()
  listener.close()
  ctx.finished[].store(true)

proc startReader*(kind: ReaderKind, chunk = 0, reply = ""): ReaderPeer =
  result = ReaderPeer()
  running.add result
  createThread(result.thread, serveReader, ReaderCtx(kind: kind, chunk: chunk,
    reply: reply, accepted: addr result.accepted, released: addr result.released,
    finished: addr result.finished, got: addr result.got))
  result.port = awaitPort()

proc connected*(p: ReaderPeer): bool = p.accepted.load
proc release*(p: ReaderPeer) = p.released.store(true)
proc over*(p: ReaderPeer): bool = p.finished.load
  ## The connection has ended.
proc received*(p: ReaderPeer): int = p.got.load

proc stop*(p: ReaderPeer) =
  p.release()
  if not p.accepted.load:            # it still waits for a client
    try:
      let s = newSocket()
      s.connect("127.0.0.1", Port(p.port))
      s.close()
    except CatchableError: discard
  joinThread(p.thread)
