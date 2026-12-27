## Sockets that take over the descriptors which a client has just closed. Whatever the
## client still writes to one of those arrives here.
import std/[nativesockets, net]

type Heirs* = object
  ends: seq[Socket]

proc startHeirs*(): Heirs =
  ## Connected pairs, more than a client has had descriptors.
  var near: seq[Socket]
  for _ in 1 .. 4: near.add newSocket(buffered = false)   # first: they get the numbers
  let listener = newSocket(buffered = false)
  listener.bindAddr(Port(0), "127.0.0.1")
  listener.listen()
  let port = listener.getLocalAddr()[1]
  for s in near:
    s.connect("127.0.0.1", port)
    var far: Socket
    listener.accept(far)
    result.ends.add [s, far]
  listener.close()

proc strayBytes*(heirs: Heirs): int =
  ## What has arrived on them, none of it sent by them. Closes them.
  for s in heirs.ends:
    var ready = @[s.getFd]
    while selectRead(ready, 50) > 0:
      let got = s.recv(4096).len
      if got == 0: break
      result += got
      ready = @[s.getFd]
  for s in heirs.ends: s.close()
