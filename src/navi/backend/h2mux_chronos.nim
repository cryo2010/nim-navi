## HTTP/2 connection multiplexer, chronos backend. The whole mux body is the shared
## `h2mux_common.nim` include; only the chronos-specific pieces below (fire-and-forget
## send, keepAlive timer, the cancellation-aware reader teardown, `newH2Mux`, `close`)
## are written per backend. See `h2mux_common.nim` for the design.

import std/[tables, deques, sets]
import pkg/chronos
import ../proto/h2/conn
import ./fairness                # sliceRestart after a real park (#462)
from ../proto/h2/frame import encodePing   # keepalive PING (a non-stream control frame)
import ../core/response          # for ResponseTooLargeError
import ../core/request           # for BodyProducer
import ../core/decompress        # for streaming response decompression
import ./chronos as be           # for Conn / BodySink
import ./api as beapi            # naviReadBufSize (the mux turn budget)

proc yieldTurn(): Future[void] {.async: (raw: true, raises: [CancelledError]).} =
  ## Give the event loop one turn unconditionally (the mux's turn budget, issue
  ## #461: the reader and the body puller each yield once per `muxTurnBudget` bytes
  ## moved without parking). The transport's own time slice (`fairness`, #462) is not
  ## enough on its own: it yields per 2000 us, and an upload next to a download needs
  ## a loop turn per peer window, so the turn rate has to follow the bytes read.
  ## A zero-delay timer, not `stepsAsync`: chronos leaves tick callbacks out of the
  ## poll timeout, so a `stepsAsync(1)` yield on an otherwise idle loop parks in the
  ## selector until unrelated I/O arrives. A due timer forces a zero timeout and
  ## completes on the next `poll`, after its I/O pass.
  sleepAsync(ZeroDuration)

template onPulled(pull: Future[string], then: untyped) =
  ## Run `then` when a producer's pending chunk is there.
  pull.addCallback(proc(_: pointer) {.gcsafe, raises: [].} = then)

proc dropPull(pull: Future[string]) = pull.cancelSoon()
  ## Cancel a producer's pending chunk, which nobody wants any more.

include ./h2mux_common

proc isCancellation(e: ref CatchableError): bool {.gcsafe, raises: [].} =
  ## chronos cancels an in-flight send via `CancelledError` (guard timeout / CancelToken).
  ## Such a cancellation is NOT a keep-alive race: the shared send-phase classifier
  ## re-raises it untouched so structured cancellation propagates.
  e of CancelledError

proc chainWait(prev: Future[void]): Future[void] {.gcsafe, raises: [].} =
  ## `join`: completes with `prev` but cancels alone. chronos propagates a
  ## cancellation into the future being awaited, so a bare `await prev` from a
  ## cancelled sender would cancel the previous sender's link.
  prev.join()

proc releaseLink(prev, mine: Future[void]) {.gcsafe, raises: [].} =
  ## A sender cancelled on `chainWait` gets here with `prev` still pending: its
  ## link is handed over to `prev`, so the senders behind it keep waiting for it.
  if prev == nil or prev.finished():
    mine.complete()
  else:
    prev.addCallback(proc(udata: pointer) {.gcsafe, raises: [].} = mine.complete())

proc trySend(mux: H2Mux, data: string) {.async.} =
  ## Fire-and-forget send that swallows errors, so it is safe to `asyncSpawn`.
  try: await mux.send(data)
  except CatchableError: discard

proc fireSend(mux: H2Mux, data: string) =
  ## chronos: `asyncSpawn` the error-swallowing `trySend` (raw-spawning `send` would
  ## leave an unhandled exception if the transport is gone).
  asyncSpawn mux.trySend(data)

proc keepAlive(mux: H2Mux) {.async.} =
  ## Once per interval (not per chunk): if a connection with active streams has gone a
  ## whole interval with no inbound frame, PING it; if the next interval is still
  ## silent, treat the connection as dead and tear it down so its streams fail over.
  ## Any inbound frame -- not only a PING ACK -- counts as liveness (the reader sets
  ## `sawFrameSinceTick`), so this tracks a live transport, not a responsive app.
  ## Racing the tick against `readerDone` lets it exit promptly when the connection
  ## closes (and cancels the pending timer, so no chronos leak).
  try:
    while mux.alive:
      let interval = mux.keepAliveMs   # read live: config may change it between ticks (#360)
      if interval <= 0:
        # Keepalive disabled (config set it to 0 on a reused mux): idle until the
        # connection closes rather than busy-spinning on a zero-length timer. A later
        # re-enable spawns a fresh loop via `applyKeepAlive`, so this one can exit.
        mux.keepAliveRunning = false
        break
      let timer = sleepAsync(interval.milliseconds)
      discard await race(timer, mux.readerDone)
      if not timer.finished: await timer.cancelAndWait()
      if not mux.alive or mux.readerDone.finished: break
      if mux.sawFrameSinceTick:
        mux.sawFrameSinceTick = false
        mux.pingOutstanding = false          # a frame arrived this interval: alive
      elif mux.activeStreams == 0 and mux.settingsSeen.finished:
        mux.pingOutstanding = false           # nothing to protect: idle without pinging
        # ... but a connection still waiting for the peer's SETTINGS IS being waited on
        # (openConnect parks on settingsSeen with zero active streams), so keep probing
        # while settingsSeen is unfinished: a peer that completes ALPN=h2 then goes dark
        # before its SETTINGS would otherwise never be torn down (issue #265).
      elif mux.pingOutstanding:               # pinged last interval, still silent: dead
        mux.alive = false
        be.shutdownConn(mux.transport)        # wake the reader; it fails streams + closes
        break
      else:
        # Fire-and-forget: do NOT join the (possibly blocked) send chain. On a network
        # partition with a request body in flight the kernel send buffer fills and
        # `sendAll` never completes; awaiting the PING here would chain behind that
        # blocked tail and park the timer loop forever, so the "pinged last interval,
        # still silent: dead" branch could never fire (issue #264). Letting the loop
        # keep ticking is what detects the dead peer, whether or not the PING gets out.
        mux.fireSend(encodePing(h2KeepAlivePayload))
        mux.pingOutstanding = true
  except CatchableError:
    discard   # a failed send/transport tears down via the reader; nothing to do here
  mux.keepAliveRunning = false   # cleared on every exit so `applyKeepAlive` can respawn

proc applyKeepAlive*(mux: H2Mux, keepAliveMs: int) =
  ## Re-apply the current config's keepalive interval to a reused mux, honoring
  ## navi's live-config contract (issue #360). The running loop reads `keepAliveMs`
  ## live each tick, so an interval change takes effect next tick and a 0 makes the
  ## loop idle out. Enabling keepalive on a mux opened with it off (no loop running)
  ## spawns one here; a value of 0 leaves none running.
  mux.keepAliveMs = keepAliveMs
  if keepAliveMs > 0 and not mux.keepAliveRunning and mux.alive:
    mux.keepAliveRunning = true
    asyncSpawn keepAlive(mux)

proc reader(mux: H2Mux) {.async.} =
  var spent = 0      # bytes read without the read parking since the last turn (#461)
  try:
    while mux.alive:
      let recvFut = be.recvSome(mux.transport)
      if not recvFut.finished: spent = 0   # the read parks: the loop turns anyway
      if mux.h2.goneAway and mux.activeStreams > 0:
        if not await withTimeout(recvFut, goAwayGraceMs.milliseconds): break
      let chunk = await recvFut
      if chunk.len == 0: break                 # peer closed
      mux.sawFrameSinceTick = true             # inbound bytes: liveness for the keepalive
      let toSend = mux.h2.feed(chunk)
      if toSend.len > 0: await mux.send(toSend)   # includes a GOAWAY on a conn error
      if mux.h2.sawPeerSettings and not mux.settingsSeen.finished:
        mux.settingsSeen.complete()               # unblocks a waiting Extended CONNECT
      mux.queueBodies()                           # move sink-stream body into recvq
      mux.wakeRecvers()                           # let sink drains pull new body + ack
      mux.dispatch()                              # complete finished buffered streams
      mux.wakeSenders()                           # a WINDOW_UPDATE may have drained a send
      if mux.h2.connError.len > 0: break          # fatal: fail all in-flight below
      if mux.h2.goneAway and mux.activeStreams == 0: break
      spent += chunk.len
      if spent >= muxTurnBudget:
        # A read buffer's worth arrived without the read parking, so the loop has
        # not turned since. Yield one AFTER the dispatch and wakes above, so the
        # pullers and senders they woke run on this turn, and so does every other
        # connection's reader: an upload's WINDOW_UPDATE gets parsed once per read's
        # worth of download, not once per fairness slice (#461; see h2mux_common).
        spent = 0
        await yieldTurn()
        sliceRestart()                            # the loop just turned
  except CatchableError as e:
    mux.readerError = e.msg   # capture WHY the reader exited (a transport read error, a
                              # runtime fault) before swallowing it, so `connDeathError`
                              # can surface it -- otherwise a soak can't tell an internal
                              # client fault from a clean peer EOF (a bare `break` above).
  # When `close` is tearing us down it has EOF'd the transport (no cancel) and owns
  # the transport close + readerDone itself, so running the teardown here too would
  # race it. Only self-exit (peer close / GOAWAY / error) runs the teardown here.
  if mux.state == msActive:                # `close` has not taken over (would be msClosing)
    # Self-exit (peer close / GOAWAY / error): the connection died unexpectedly (not a
    # deliberate `close()`, which sets `deliberateClose` first and is gated by
    # `state == msActive` here). Each waiter is classified per-stream by `failAll` ->
    # `connDeathError`: a written-but-no-response waiter is the keep-alive race, a
    # never-written / REFUSED one is unprocessed.
    mux.failAll("navi: http/2 connection closed")
    if mux.state != msTransportClosed:     # `close` may race us mid-teardown: whoever
      mux.state = msTransportClosed        # reaches this state first owns the be.close, so
      try: await be.close(mux.transport)   # the transport (and its unshared SSL_CTX) is
      except CatchableError: discard       # never freed twice (issue #314)
    if not mux.settingsSeen.finished: mux.settingsSeen.complete()  # unblock a pending
    if not mux.readerDone.finished: mux.readerDone.complete()      # openConnect (dead conn)

proc newH2Mux*(transport: be.Conn, maxBody = 0, decompress = false,
               keepAliveMs = 0, streamWindow = 0,
               connWindow = 0): Future[H2Mux] {.async.} =
  ## Take ownership of a freshly connected h2 transport, send the preface, and
  ## start the background reader. For the windows see `initH2Conn`.
  let mux = H2Mux(transport: transport, alive: true,
                  h2: initH2Conn(maxBody, streamWindow, connWindow),
                  decompress: decompress, cap: maxBody, keepAliveMs: keepAliveMs,
                  readerDone: newFuture[void]("h2mux.readerDone"),
                  settingsSeen: newFuture[void]("h2mux.settingsSeen"),
                  waiters: initTable[uint32, Future[H2Response]](),
                  sendReady: initTable[uint32, seq[Future[void]]](),
                  sinkStreams: initHashSet[uint32](),
                  sentStreams: initHashSet[uint32](),
                  recvq: initTable[uint32, Deque[string]](),
                  recvReady: initTable[uint32, Future[void]](),
                  decoders: initTable[uint32, CappedDecoder](),
                  pendingSlots: initDeque[Future[void]]())
  try:
    await be.sendAll(transport, mux.h2.preamble())
  except CatchableError:
    # The reader (which owns closing the transport) has not started yet, so if the
    # preface send fails nothing else closes the transport we just took ownership of.
    # Close it here before re-raising, or the fd/TLS handle leaks -- the caller's
    # `except` frees the pending-future, not this connection (issue #311).
    await be.close(transport)
    raise
  mux.readerFut = reader(mux)   # held (not asyncSpawn'd) so close can join it
  if keepAliveMs > 0:
    mux.keepAliveRunning = true
    asyncSpawn keepAlive(mux)   # self-exits when readerDone completes
  result = mux

proc newH2TunnelMux*(transport: be.Conn, keepAliveMs = 0, streamWindow = 0,
                     connWindow = 0): Future[H2Mux] {.async.} =
  ## The dedicated mux for an Extended CONNECT tunnel (a WebSocket over h2,
  ## `doWebsocketH2`): nothing but the tunnel ever rides it, so it is opened with
  ## neither a body cap nor content decoding.
  ## - Cap 0: the tunnel is not a response body, so `maxResponseBytes` must not
  ##   bound it (#470). A capped mux would RST the tunnel once its frames passed
  ##   the cap in total; `maxMessageBytes` is the WebSocket's bound.
  ## - No decoding: a CONNECT 2xx has no content (RFC 9110 9.3.6), so a
  ##   `content-encoding` on it must not turn the tunnel into a decoder. With cap 0
  ##   that decoder would also be unbounded, a decompression bomb that materializes
  ##   whole decoded chunks before the ws framing layer sees them. Tunnel bytes pass
  ##   through verbatim, as on the sync, h1 and h3 legs.
  result = await newH2Mux(transport, 0, false, keepAliveMs, streamWindow, connWindow)

proc close*(mux: H2Mux) {.async.} =
  ## Shut the shared connection down: fail any in-flight streams, close the
  ## transport so the reader's parked read completes with EOF, then let the reader
  ## unwind on its own. We deliberately do NOT cancel the reader: cancelling a
  ## chronos StreamTransport read in flight leaks the read's future/buffers, so we
  ## EOF it via `closeWait` instead. `msClosing` tells the reader to leave the
  ## transport teardown to us.
  if mux.readerDone.finished: return   # reader already exited (e.g. peer closed)
  if mux.state == msActive: mux.state = msClosing   # don't regress past a reader that is
                                       # already mid-teardown (it may have set
                                       # msTransportClosed while parked at its own be.close);
                                       # the msTransportClosed guard below then skips (#314)
  mux.deliberateClose = true           # so a woken sink/gated request reports a plain
  mux.alive = false                    # client-close IOError, not a retryable race
  mux.failAll("navi: client closed")
  # A guard timeout / CancelToken can cancel this close() while it is parked on an
  # await below. Capture the cancellation rather than swallowing it, finish the
  # bookkeeping so no waiter (a pending openConnect on settingsSeen, keepAlive on
  # readerDone) is stranded, then re-raise so structured cancellation still
  # propagates to the caller: a swallowed CancelledError would have this proc report
  # a clean close on a cancelled one (issue #316).
  var cancelled: ref CancelledError
  if mux.state != msTransportClosed:     # the reader's self-exit teardown may already own
    mux.state = msTransportClosed        # the close; don't double-close it (issue #314).
    try: await be.close(mux.transport)   # EOFs the reader's parked read (no cancel)
    except CancelledError as e: cancelled = e
    except CatchableError: discard
  if cancelled == nil and mux.readerFut != nil and not mux.readerFut.finished:
    try: await mux.readerFut           # it observes EOF and returns; no cancellation
    except CancelledError as e: cancelled = e
    except CatchableError: discard
  if not mux.settingsSeen.finished: mux.settingsSeen.complete()  # unblock a pending openConnect
  if not mux.readerDone.finished: mux.readerDone.complete()
  if cancelled != nil: raise cancelled
