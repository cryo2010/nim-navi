## A cleartext peer that answers one request per connection, each with the next of a list
## of replies (the last one again after that), and keeps the heads it was sent. After an
## `answer` with `keep` it takes another request on the connection, until the client closes.
import std/[atomics, locks, net, os, strutils]
import ./support_port

type
  HeadsPeer* = ref object
    port*: int
    lock: Lock
    heads: seq[string]
    replies: seq[string]
    stopping: Atomic[bool]
    thread: Thread[ptr HeadsPeerObj]
  HeadsPeerObj = typeof(HeadsPeer()[])

const patienceMs = 10_000

proc serveHeads(peer: ptr HeadsPeerObj) {.thread.} =
  let listener = listenAnywhere()
  var served = 0
  while true:
    var client: Socket
    try:
      listener.accept(client)
      if peer.stopping.load:
        client.close()
        break
      var more = true
      while more:
        var head = ""
        while "\r\n\r\n" notin head:
          let b = client.recv(1, timeout = patienceMs)
          if b.len == 0: raise newException(IOError, "the client hung up")
          head.add b
        withLock peer.lock: {.cast(gcsafe).}: peer.heads.add head
        let reply = peer.replies[min(served, peer.replies.high)]
        # No SafeDisconn: on Windows std/net then retries a reset for good.
        client.send(reply, flags = {})
        inc served
        more = "Connection: keep-alive" in reply
    except CatchableError: discard
    if not client.isNil: client.close()
  listener.close()

proc startHeads*(replies: varargs[string]): HeadsPeer =
  result = HeadsPeer(replies: @replies)
  initLock result.lock
  createThread(result.thread, serveHeads, addr result[])
  result.port = awaitPort()

proc finish*(peer: HeadsPeer): seq[string] =
  ## The heads of the requests, once the thread has ended.
  peer.stopping.store(true)
  let last = newSocket()
  last.connect("127.0.0.1", Port(peer.port))
  joinThread(peer.thread)
  last.close()
  peer.heads

proc answer*(status: int, fields = "", body = "", keep = false): string =
  "HTTP/1.1 " & $status & " x\r\n" & fields & "Content-Length: " & $body.len &
    "\r\nConnection: " & (if keep: "keep-alive" else: "close") & "\r\n\r\n" & body
