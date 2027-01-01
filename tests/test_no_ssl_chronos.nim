## navi/chronos in a program that is built without -d:ssl, which cannot do https.
import unittest
import std/os
import navi/chronos

static: doAssert not defined(ssl)

when defined(posix):
  import std/posix

  proc openFds(): int =
    for fd in 0 .. 1023:
      if fcntl(cint(fd), F_GETFD) != -1: inc result

suite "chronos without -d:ssl":
  test "a redirect to https over a unixSocket should leave no connection open":
    when not defined(posix): skip()
    else:
      proc serve(server: StreamServer, peer: StreamTransport) {.async: (raises: []).} =
        try:
          while (await peer.readLine()).len > 0: discard
          discard await peer.write("HTTP/1.1 302 Found\r\nLocation: https://a.test/\r\n" &
                                   "Connection: close\r\nContent-Length: 0\r\n\r\n")
        except CatchableError: discard
        await peer.closeWait()

      let path = getTempDir() / "navi-no-ssl-" & $getCurrentProcessId() & ".sock"
      removeFile(path)
      defer: removeFile(path)
      let server = createStreamServer(initTAddress(path), serve)
      server.start()
      var config = initNaviConfig()
      config.unixSocket = path
      config.retry.limit = 0
      let api = newNavi(config)
      let before = openFds()
      for _ in 1 .. 5:
        expect ValueError: discard waitFor api.get("http://a.test/")
      waitFor api.close()
      waitFor sleepAsync(50.milliseconds)
      check openFds() <= before
      server.stop()
      waitFor server.closeWait()
