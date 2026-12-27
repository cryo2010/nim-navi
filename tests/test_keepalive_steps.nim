## What the keepalives of http/2 and WebSocket make of a peer that is silent, and what
## they take for a sign of life; see navi/backend/unsent.
import unittest
import std/[nativesockets, net, os]
import navi/backend/unsent

suite "keepalive":
  test "a second silent interval in a row ends it, but not one after some progress":
    var pinged = false
    proc steps(busy: varargs[bool]): seq[QuietStep] =
      for b in busy: result.add pinged.quietInterval(b)
    check steps(false, false) == [qsPing, qsDead]
    pinged = false
    check steps(false, true, false, true, false, false) ==
      [qsPing, qsWait, qsPing, qsWait, qsPing, qsDead]

  when defined(linux) or defined(macosx):
    test "a peer counts as busy while it works off a backlog, not when its system says so":
      let listener = newSocket(buffered = false)
      listener.setSockOpt(OptReuseAddr, true)
      listener.bindAddr(Port(0), "127.0.0.1")
      listener.listen()
      let client = newSocket(buffered = false)
      client.connect("127.0.0.1", listener.getLocalAddr()[1])
      var peer: Socket
      listener.accept(peer)
      client.getFd.setBlocking(false)
      let waits = (ref SendWaits)()
      var last = look(waits, client.getFd).taken

      proc push(n: int): int =
        ## Send up to `n` bytes, until no more fit.
        let data = newString(16 * 1024)
        while result < n:
          let sent = client.getFd.send(unsafeAddr data[0], cint(min(data.len, n - result)), 0)
          if sent <= 0: break
          result += sent
        waits.accepted += result
        sleep(100)
      proc busy(): bool = busyPeer(last, waits, client.getFd, writing = false)
      proc pull(n: int) =
        var left = n
        while left > 0: left -= peer.recv(min(left, 65536)).len
        sleep(300)

      # A peer that reads nothing: its system takes these all the same.
      for _ in 1 .. 3:
        check push(20_000) == 20_000
        check unsentBytes(client.getFd) == 0
        check not busy()
      var sent = 0
      for _ in 1 .. 50:                        # (the peer's buffer may grow)
        sent += push(50_000_000)
        if unsentBytes(client.getFd) > 64 * 1024: break
      discard busy()
      check unsentBytes(client.getFd) > 16 * 1024
      check not busy()                         # nothing has moved since
      pull(60_000 + sent)
      check unsentBytes(client.getFd) == 0
      check busy()                             # the end of the backlog went out just now
      check not busy()
      check push(20_000) == 20_000
      check not busy()
      client.close()
      peer.close()
      listener.close()
