## The server side of the targets that run a real client: a Unix socket in this process,
## driven by hand between two turns of the client's event loop. No thread, so that an input
## does the same each time, but for the time limits of the client itself.
import std/[exitprocs, nativesockets, os, posix]

type Peer* = ref object
  ## The server's end of a connection.
  fd: SocketHandle
  outbuf: string
  ending, endSent: bool            ## the end of sending is to come, or has
  ended*: bool                     ## the client has closed its end, or this one is closed

let socketPath* = getTempDir() / "navi-fuzz-" & $getCurrentProcessId() & ".sock"

proc unblock(fd: SocketHandle) =
  doAssert fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) or O_NONBLOCK) != -1

proc listenHere(): SocketHandle =
  removeFile(socketPath)
  result = socket(AF_UNIX, SOCK_STREAM, 0)
  var address: Sockaddr_un
  address.sun_family = AF_UNIX.TSa_Family
  doAssert socketPath.len < address.sun_path.len
  copyMem(addr address.sun_path, addr socketPath[0], socketPath.len)
  doAssert bindSocket(result, cast[ptr SockAddr](addr address), SockLen(sizeof address)) == 0
  doAssert nativesockets.listen(result, 64) == 0
  result.unblock()

let listener = listenHere()
addExitProc(proc() {.noconv.} = discard unlink(socketPath.cstring))

proc acceptPeer*(): Peer =
  ## The next connection that a client has made, or nil.
  let fd = accept(listener, nil, nil)
  if fd == osInvalidSocket: return nil
  fd.unblock()
  Peer(fd: fd)

proc close*(p: Peer) =
  ## Close the connection. If the client has sent something that was not read, it meets a
  ## reset instead of an end.
  if p.fd != osInvalidSocket: nativesockets.close(p.fd)
  p.fd = osInvalidSocket
  p.ended = true

proc closed*(p: Peer): bool = p.fd == osInvalidSocket

proc flush*(p: Peer) =
  ## Send what the client has room for.
  while p.outbuf.len > 0 and not p.closed:
    let n = send(p.fd, addr p.outbuf[0], p.outbuf.len, MSG_NOSIGNAL)
    if n <= 0:
      if errno notin [EAGAIN, EWOULDBLOCK, EINTR]: p.outbuf.setLen(0)   # the client is gone
      return
    p.outbuf = p.outbuf.substr(n)
  if p.ending and not p.endSent and not p.closed:
    p.endSent = true
    discard shutdown(p.fd, SHUT_WR)

proc say*(p: Peer, data: string) =
  doAssert not p.ending, "the server says something after its end"
  p.outbuf.add data
  p.flush()

proc endSending*(p: Peer) =
  ## Send nothing more. What was said before still goes out first, by `flush`.
  p.ending = true
  p.flush()

proc unsent*(p: Peer): int = p.outbuf.len

proc hear*(p: Peer): string =
  ## All that has arrived from the client.
  var chunk {.noinit.}: array[16384, char]
  while not p.ended:
    let n = recv(p.fd, addr chunk[0], chunk.len, 0)
    if n > 0:
      let at = result.len
      result.setLen(at + n)
      copyMem(addr result[at], addr chunk[0], n)
    elif n == 0 or errno notin [EAGAIN, EWOULDBLOCK, EINTR]: p.ended = true
    elif errno != EINTR: break

proc openDescriptors*(): int =
  const dir = when defined(linux): "/proc/self/fd" else: "/dev/fd"
  for _ in walkDir(dir): inc result
