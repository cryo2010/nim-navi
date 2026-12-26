## A peer that reads one request, answers it only when told to, and then counts what else
## the client sends. For tests of what a connection does while its client is closed.
import std/[atomics, net, os, strutils]
import ./support_port

type
  GateCtx = object
    reply: string
    held, released, gone: ptr Atomic[bool]
    extra: ptr Atomic[int]

  GatePeer* = ref object
    port*: int
    held, released, gone: Atomic[bool]
    extra: Atomic[int]
    thread: Thread[GateCtx]

const patienceMs = 10_000

var running: seq[GatePeer]     # the threads use their peer's memory, whatever the test does

proc serveGate(ctx: GateCtx) {.thread.} =
  let listener = listenAnywhere()
  var client: Socket
  try:
    listener.accept(client)
    var head = ""
    while "\r\n\r\n" notin head:
      let b = client.recv(1, timeout = patienceMs)
      if b.len == 0: raise newException(IOError, "the client hung up")
      head.add b
    ctx.held[].store(true)
    for _ in 1 .. patienceMs div 5:
      if ctx.released[].load: break
      sleep(5)
    # No SafeDisconn: on Windows std/net then retries a reset for good.
    client.send(ctx.reply, flags = {})
    while true:
      let chunk = client.recv(1, timeout = patienceMs)
      if chunk.len == 0: break
      discard ctx.extra[].fetchAdd(1)
    ctx.gone[].store(true)
  except TimeoutError: discard         # `gone` stays false: the client leaked it
  except CatchableError: ctx.gone[].store(true)
  if not client.isNil: client.close()
  listener.close()

proc startGate*(reply: string): GatePeer =
  result = GatePeer()
  running.add result
  createThread(result.thread, serveGate, GateCtx(reply: reply, held: addr result.held,
    released: addr result.released, gone: addr result.gone, extra: addr result.extra))
  result.port = awaitPort()

proc holding*(peer: GatePeer): bool =
  ## It has the request and has not answered.
  peer.held.load

proc release*(peer: GatePeer) = peer.released.store(true)

proc finish*(peer: GatePeer): tuple[gone: bool, extra: int] =
  ## Whether the client hung up, and the bytes it sent after the reply.
  peer.release()
  joinThread(peer.thread)
  (peer.gone.load, peer.extra.load)
