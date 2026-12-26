## An event stream server for sse_end_spec.nim. Each connection carries one stream, and
## the path says how it goes on after the event "one":
##
##   /silent   no more bytes
##   /cut      half a chunk, then the end of the connection
##   /huge     a line longer than an event may be
##   /paced    four more events, "0" to "3", 150 ms apart, and then the end of the body
##
## It runs until the process ends. One thread per connection.
import std/[net, os, strutils]
from std/nativesockets import SocketHandle, accept, osInvalidSocket
import navi/proto/sse

proc chunk(data: string): string = toHex(data.len) & "\r\n" & data & "\r\n"

proc serve(fd: SocketHandle) {.thread.} =
  {.cast(gcsafe).}:
    let c = newSocket(fd, buffered = false)
    try:
      var head = ""
      while "\r\n\r\n" notin head:
        let b = c.recv(1)
        if b.len == 0: return
        head.add b
      c.send("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n" &
             "connection: close\r\ntransfer-encoding: chunked\r\n\r\n" & chunk("data: one\n\n"), {})
      case head.split(' ')[1]
      of "/cut":
        c.send("ff\r\ndata: tw", {})
        return
      of "/huge": c.send(chunk("data: " & repeat('x', maxSseEventBytes + 1)), {})
      of "/paced":
        for i in 0 .. 3:
          sleep(150)
          c.send(chunk("data: " & $i & "\n\n"), {})
        c.send("0\r\n\r\n", {})
      else: discard
      while c.recv(1).len > 0: discard          # until the client goes
    except CatchableError: discard
    finally: c.close()

proc accepting(l: SocketHandle) {.thread.} =
  while true:
    let (fd, _) = accept(l)
    if fd == osInvalidSocket: return
    createThread(create(Thread[SocketHandle])[], serve, fd)

proc startSseServer*(): string =
  ## Returns the base URL.
  let l = newSocket(buffered = false)       # closed by the end of the process only
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  result = "http://127.0.0.1:" & $l.getLocalAddr()[1].int
  createThread(create(Thread[SocketHandle])[], accepting, l.getFd())
