## An http/1.1 server for expect_spec.nim that goes by what it has of the request body. It
## runs until the process ends, with a thread for each connection.
import std/[atomics, net, os, strutils]
from std/nativesockets import SocketHandle, accept, osInvalidSocket, setBlocking
import ./support_exit

var early*: Atomic[int]        ## bytes that came between an interim response and the 100
var bodyBytes*: Atomic[int]    ## request body that has arrived, with its framing
var refused*: Atomic[bool]     ## the final answer is out, in the middle of the body

proc serve(fd: SocketHandle) {.thread.} =
  {.cast(gcsafe).}:
    let c = newSocket(fd, buffered = false)
    try:
      while true:
        var head = ""
        while not head.endsWith("\r\n\r\n"):
          let got = c.recv(1)
          if got.len == 0: return
          head.add got
        var body = ""
        proc arrives(what: string) =
          while what notin body:
            let got = c.recv(4096)
            if got.len == 0: raise newException(IOError, "the client is gone")
            body.add got
            bodyBytes.atomicInc got.len
        const fine = "Content-Length: 4\r\n\r\n"
        case head.split(' ')[1]
        of "/hints":
          # Interim responses that are not the go-ahead. What comes within a moment is
          # early; a slow machine only makes the test more lenient.
          for status in ["102 Processing", "103 Early Hints", "199 Whatever"]:
            c.send("HTTP/1.1 " & status & "\r\nLink: </a>\r\n\r\n", {})
          sleep(150)
          c.getFd.setBlocking(false)
          let got = (try: c.recv(4096) except CatchableError: "")
          c.getFd.setBlocking(true)
          early.atomicInc got.len
          body.add got
          c.send("HTTP/1.1 100 Continue\r\n\r\n", {})
          arrives("0\r\n\r\n")
          c.send("HTTP/1.1 200 OK\r\n" & fine & "fine", {})
        of "/hints-refused":
          c.send("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 413 X\r\n" & fine & "nope", {})
        of "/hints-flood":
          while true: c.send(repeat("HTTP/1.1 103 Early Hints\r\n\r\n", 4000), {})
        of "/together":
          # The final head right behind the 100, and the rest only for the body.
          c.send("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n" & fine, {})
          arrives("0\r\n\r\n")
          c.send("fine", {})
        of "/refuse":
          arrives("first")
          c.send("HTTP/1.1 413 X\r\n" & fine & "nope", {})
          refused.store(true)
          while c.recv(4096).len > 0: discard
          return
        else:
          arrives("0\r\n\r\n")
          c.send("HTTP/1.1 200 OK\r\n" & fine & "fine", {})
    except CatchableError: discard
    finally:
      try: c.close()
      except CatchableError: discard

proc accepting(l: SocketHandle) {.thread.} =
  while true:
    let (fd, _) = accept(l)
    if fd == osInvalidSocket: return
    startServing(serve, fd)

proc startExpecting*(): string =
  ## Returns the base URL.
  let l = newSocket(buffered = false)
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  result = "http://127.0.0.1:" & $l.getLocalAddr()[1].int
  createThread(create(Thread[SocketHandle])[], accepting, l.getFd())
