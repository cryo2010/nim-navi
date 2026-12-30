## An http/1.1 origin that takes its time, for deadlines that span several requests of one
## call (hops_spec.nim). One thread per connection; it runs until the program ends.
##
##   /hop/N    after 250 ms a redirect to /hop/N+1, for ever
##   /auth     after 250 ms a Digest challenge, or with an answer to one a redirect to itself
##   /digest/N       a Digest challenge, or with an answer for this very path a redirect to
##                   /digest/N+1, and from /digest/2 a 200
##   /digest-to/PORT the same, with a redirect to /seen on that port
##   /digest-cookie  a challenge that sets the cookie n=1, then 200 with the Cookie field
##   /busy-cookie    503 that sets the cookie n=1, then 200 with the Cookie field
##   /busy-cookie/N  the same, with the 200 after N ms
##   /busy/N   503 after N ms
##   /auth-hang   after 800 ms a Digest challenge, and no answer to one that is met
##   /old-cookie     200 that sets the cookie n=0
##   /to-slow/N   a redirect to /slow/N
##   /slow-to-ok/N   a redirect to /ok after N ms
##   /slow-to-name   a redirect to http://silent-hop.test/ after 1500 ms
##   /slow/N   200 after N ms
##   /seen     200 with the Authorization field, or "none"
##   /silent   no answer
##   /drip     200 at once, then one byte of the body every 50 ms, for 10 s
##   /events   a stream of the events 1 and, 600 ms later, 2
##   /close    the connection is closed without an answer
##   /busy     503
##   /ok       200
import std/[net, os, strutils, atomics]
from std/nativesockets import SocketHandle, accept, osInvalidSocket

var hits*: Atomic[int]       ## requests that have arrived

const hopMs* = 250

proc reply(c: Socket, head: string, body = "") =
  # `flags = {}`: with the default std/net sends to a closed connection for ever on Windows.
  c.send("HTTP/1.1 " & head & "\r\nContent-Length: " & $body.len & "\r\n\r\n" & body, flags = {})

proc serveConn(fd: SocketHandle) {.thread.} =
  let c = newSocket(fd, buffered = false)
  try:
    while true:
      var head = ""
      while not head.endsWith("\r\n\r\n"):
        let ch = c.recv(1)
        if ch.len == 0: return
        head.add ch
      discard hits.fetchAdd(1)
      let path = head.split(' ')[1]
      if path.startsWith("/hop/"):
        sleep(hopMs)
        c.reply("302 Found\r\nLocation: /hop/" & $(parseInt(path[5 .. ^1]) + 1))
      elif path == "/auth":
        sleep(hopMs)
        if "authorization: digest" in head.toLowerAscii: c.reply("302 Found\r\nLocation: /auth")
        else: c.reply("401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\"")
      elif path.startsWith("/to-slow/"): c.reply("302 Found\r\nLocation: " & "/" & path[4 .. ^1])
      elif path.startsWith("/slow-to-ok/"):
        sleep(parseInt(path[12 .. ^1]))
        c.reply("302 Found\r\nLocation: /ok")
      elif path == "/slow-to-name":
        sleep(1500)
        c.reply("302 Found\r\nLocation: http://silent-hop.test/")
      elif path.startsWith("/busy/"):
        sleep(parseInt(path[6 .. ^1]))
        c.reply("503 Service Unavailable")
      elif path == "/auth-hang":
        if "uri=" notin head:
          sleep(800)
          c.reply("401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\"")
      elif path.startsWith("/slow/"):
        sleep(parseInt(path[6 .. ^1]))
        c.reply("200 OK", "ok")
      elif path == "/old-cookie": c.reply("200 OK\r\nSet-Cookie: n=0; Path=/")
      elif path == "/digest-cookie" or path.startsWith("/busy-cookie"):
        var cookie = ""
        for line in head.splitLines:
          if line.toLowerAscii.startsWith("cookie:"): cookie = line[7 .. ^1].strip
        if path == "/digest-cookie" and "uri=" notin head:
          c.reply("401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\"\r\n" &
                  "Set-Cookie: n=1; Path=/")
        elif path != "/digest-cookie" and "n=1" notin cookie:
          c.reply("503 Service Unavailable\r\nSet-Cookie: n=1; Path=/", cookie)
        else:
          if path.startsWith("/busy-cookie/"): sleep(parseInt(path[13 .. ^1]))
          c.reply("200 OK", cookie)
      elif path.startsWith("/digest"):
        if ("uri=\"" & path & "\"") notin head:
          c.reply("401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"" &
                  path & "\", qop=\"auth\"")
        elif path.startsWith("/digest-to/"):
          c.reply("302 Found\r\nLocation: http://127.0.0.1:" & path[11 .. ^1] & "/seen")
        elif path == "/digest/2": c.reply("200 OK", "in")
        else: c.reply("307 Temporary Redirect\r\nLocation: /digest/" &
                      $(parseInt(path[8 .. ^1]) + 1))
      elif path == "/seen":
        var seen = "none"
        for line in head.splitLines:
          if line.toLowerAscii.startsWith("authorization:"): seen = line
        c.reply("200 OK", seen)
      elif path == "/silent": discard
      elif path == "/drip":
        c.send("HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n", flags = {})
        for _ in 0 ..< 200:
          sleep(50)
          c.send("x", flags = {})
      elif path == "/events":
        c.send("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n", flags = {})
        sleep(600)
        c.send("data: 2\n\n", flags = {})
        return
      elif path == "/close": return
      elif path == "/busy": c.reply("503 Service Unavailable")
      else: c.reply("200 OK", "ok")
  except CatchableError: discard
  finally: c.close()

proc accepting(fd: SocketHandle) {.thread.} =
  while true:
    let (conn, _) = accept(fd)
    if conn == osInvalidSocket: return
    # Never freed: the thread runs for as long as the program.
    createThread(create(Thread[SocketHandle])[], serveConn, conn)

proc startHops*(): string =
  ## Start it and return its base URL.
  let listener = newSocket()
  listener.bindAddr(Port(0), "127.0.0.1")
  listener.listen()
  result = "http://127.0.0.1:" & $listener.getLocalAddr()[1].int
  createThread(create(Thread[SocketHandle])[], accepting, listener.getFd())
