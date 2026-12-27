## An http/1.1 keep-alive server that answers when told to. It runs on its own thread and
## serves one connection after the other. The path says what a request gets:
## `/<ms>/ok`, `/<ms>/part` (a body that never ends), `/<ms>/again` (a redirect to
## `/<ms>/ok`), `/<ms>/ws` or `/<ms>/hangup` (nothing), after so many ms.
import std/[atomics, net, os, strutils]
import navi/proto/ws
import ./support_port

type
  LateCtx = object
    connected, stopping: ptr Atomic[bool]
  LatePeer* = ref object
    port*: int
    connected, stopping: Atomic[bool]
    thread: Thread[LateCtx]

var running: seq[LatePeer]      # the threads use their peer's memory, whatever happens

proc serveOne(c: Socket) =
  while true:
    var head = ""
    while "\r\n\r\n" notin head:
      let b = c.recv(1)
      if b.len == 0: return
      head.add b
    var left = 0
    var key = ""
    for line in head.splitLines:
      if line.toLowerAscii.startsWith("content-length:"):
        left = parseInt(line.split(':', 1)[1].strip)
      elif line.toLowerAscii.startsWith("sec-websocket-key:"):
        key = line.split(':', 1)[1].strip
    while left > 0:
      let part = c.recv(left)
      if part.len == 0: return
      left -= part.len
    let path = head.split(' ')[1].split('/')
    sleep(parseInt(path[1]))
    case path[2]
    of "ok": c.send("HTTP/1.1 200 OK\r\nSet-Cookie: late=1\r\nContent-Length: 2\r\n\r\nok", flags = {})
    of "again": c.send("HTTP/1.1 302 Found\r\nLocation: /" & path[1] &
                       "/ok\r\nContent-Length: 0\r\n\r\n", flags = {})
    of "hangup": return
    of "part": c.send("HTTP/1.1 200 OK\r\nSet-Cookie: late=1\r\nContent-Length: 1000\r\n\r\nsome", flags = {})
    else:
      c.send("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" &
             "Connection: Upgrade\r\nSec-WebSocket-Accept: " & acceptFor(key) &
             "\r\n\r\n", flags = {})
      while c.recv(4096).len > 0: discard
      return

proc serveLate(ctx: LateCtx) {.thread.} =
  let listener = listenAnywhere()
  while true:
    var c: Socket
    listener.accept(c)
    if ctx.stopping[].load: (c.close(); break)
    ctx.connected[].store(true)
    try: serveOne(c)
    except CatchableError: discard
    c.close()
    ctx.connected[].store(false)
  listener.close()

proc startLate*(): LatePeer =
  result = LatePeer()
  running.add result
  createThread(result.thread, serveLate, LateCtx(connected: addr result.connected,
                                                 stopping: addr result.stopping))
  result.port = awaitPort()

proc connected*(p: LatePeer): bool = p.connected.load
  ## A client has a connection open.
proc url*(p: LatePeer, path: string, scheme = "http"): string =
  scheme & "://127.0.0.1:" & $p.port & path

proc stop*(p: LatePeer) =
  ## Every connection must have ended.
  p.stopping.store(true)
  let s = newSocket()
  s.connect("127.0.0.1", Port(p.port))
  s.close()
  joinThread(p.thread)
