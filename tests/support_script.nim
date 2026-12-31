## An http/1.1 server that gives scripted answers, one connection each, and keeps the
## request heads. For tests that count what reached the network.

import std/[net, strutils]
import ./support_shared
from ./support_port import hangUp
export net.close

type
  ScriptObj = object
    port: int
    ready: bool
    answers: seq[string]
    heads: SharedText
    th: Thread[ptr ScriptObj]
  ScriptSrv* = ptr ScriptObj

proc answer*(status: int, fields: openArray[(string, string)] = [], body = ""): string =
  result = "HTTP/1.1 " & $status & " X\r\nConnection: close\r\n"
  for (name, value) in fields: result.add name & ": " & value & "\r\n"
  if status notin [204, 304]: result.add "Content-Length: " & $body.len & "\r\n"
  result.add "\r\n" & (if status in [204, 304]: "" else: body)

proc serve(s: ScriptSrv) {.thread.} =
  var server = newSocket()
  server.setSockOpt(OptReuseAddr, true)
  server.bindAddr(Port(0), "127.0.0.1")
  server.listen()
  var served = 0
  s.port = server.getLocalAddr()[1].int
  atomicStoreN(addr s.ready, true, ATOMIC_RELEASE)
  while true:
    var client: Socket
    server.accept(client)
    var head = ""
    try:
      while not head.endsWith("\r\n\r\n"):
        let c = client.recv(1)
        if c.len == 0: break
        head.add c
      if head.len > 0:
        s.heads.add head
        let reply = if served < s.answers.len: s.answers[served]
                    else: answer(500, body = "not in the script")
        inc served
        client.send(reply, flags = {})
    except CatchableError: discard          # the client went away
    hangUp(client.getFd, patienceMs = 1000) # there may be a body that nobody has read
    if head.len == 0: break                 # `stop`
  server.close()

proc startScript*(answers: varargs[string]): ScriptSrv =
  result = createShared(ScriptObj)
  result.answers = @answers
  createThread(result.th, serve, result)
  while not atomicLoadN(addr result.ready, ATOMIC_ACQUIRE): cpuRelax()

proc url*(s: ScriptSrv, path = "/"): string = "http://127.0.0.1:" & $s.port & path

proc deafServer*(): (Socket, string) =
  ## A server that takes connections and never answers, and its URL. To be closed.
  result[0] = newSocket()
  result[0].bindAddr(Port(0), "127.0.0.1")
  result[0].listen()
  result[1] = "http://127.0.0.1:" & $result[0].getLocalAddr()[1].int

proc stop*(s: ScriptSrv): seq[string] =
  ## End the server and return the request heads it got.
  let sock = dial("127.0.0.1", Port(s.port))
  sock.close()
  joinThread(s.th)
  result = s.heads.takeHeads()
  s.answers.reset
  deallocShared(s)
