## HTTP/2 connection multiplexer, asyncdispatch backend. The whole mux body is the
## shared `h2mux_common.nim` include; only the async-runtime-specific pieces below
## (fire-and-forget send, keepAlive timer, reader teardown, `newH2Mux`, `close`) are
## written per backend. See `h2mux_common.nim` for the design.

import std/[asyncdispatch, tables, deques, sets]
import ../proto/h2/conn
import ./fairness                # sliceRestart after a real park (#462)
from ../proto/h2/frame import encodePing   # keepalive PING (a non-stream control frame)
import ../core/response          # for ResponseTooLargeError
import ../core/request           # for BodyProducer
import ../core/decompress        # for streaming response decompression
import ./asyncdispatch as be     # for Conn / BodySink
import ./api as beapi            # naviReadBufSize (the mux turn budget)

proc yieldTurn(): Future[void] =
  ## Give the event loop one turn unconditionally (the mux's turn budget, issue
  ## #461: the reader and the body puller each yield once per `muxTurnBudget` bytes
  ## moved without parking). The transport's own time slice (`fairness`, #462) is not
  ## enough on its own: it yields per 2000 us, and an upload next to a download needs
  ## a loop turn per peer window, so the turn rate has to follow the bytes read.
  ## A zero-delay timer, not `callSoon`: asyncdispatch runs callbacks queued while
  ## it drains its callback list in that same drain, so a `callSoon` yield would
  ## never let the selector run. A due timer completes on the next `poll`, after its
  ## I/O pass.
  sleepAsync(0)

template onPulled(pull: Future[string], then: untyped) =
  ## Run `then` when a producer's pending chunk is there.
  pull.addCallback(proc() {.gcsafe.} = then)

proc dropPull(pull: Future[string]) = discard
  ## asyncdispatch cannot cancel: the chunk is ignored when it arrives.

include ./h2mux_common

proc isCancellation(e: ref CatchableError): bool {.gcsafe, raises: [].} =
  ## asyncdispatch has no structured cancellation, so a send-phase error is never a
  ## cancellation here (the shared classifier treats it as a transport failure).
  discard e
  false

proc chainWait(prev: Future[void]): Future[void] {.gcsafe, raises: [].} =
  ## asyncdispatch has no cancellation: the previous link itself is the wait.
  prev

proc releaseLink(prev, mine: Future[void]) {.gcsafe, raises: [].} =
  ## Without cancellation `prev` has always finished by the time a sender lets go.
  try: mine.complete()
  except Exception: discard

proc trySend(mux: H2Mux, data: string) {.async.} =
  ## Fire-and-forget send that swallows errors, so it is safe to `asyncCheck`.
  ## asyncdispatch's `asyncCheck` re-raises a failed future's exception in the
  ## global loop callback (an uncaught crash), so the raw `send` -- which fails
  ## whenever the peer has gone away, e.g. a chaos server that RST the connection
  ## mid-stream -- must be wrapped here rather than guarded at the (synchronous)
  ## spawn site, where the try/except never sees the later async failure.
  try: await mux.send(data)
  except CatchableError: discard

proc fireSend(mux: H2Mux, data: string) {.gcsafe, raises: [].} =
  ## asyncdispatch has no untracked spawn, so `asyncCheck` the serialized send and
  ## drop the returned future. We `asyncCheck` the error-swallowing `trySend` (not
  ## `send` directly): a bare failed `send` future would surface as an unhandled
  ## exception in asyncCheck's global callback. The stream-teardown paths that fire
  ## a best-effort RST cannot handle a scheduler failure, so stay fully non-raising.
  try: asyncCheck mux.trySend(data)
  except Exception: discard

proc keepAlive(mux: H2Mux) {.async.} =
  ## Once per interval (not per chunk): if a connection with active streams has gone a
  ## whole interval with no inbound frame, PING it; if the next interval is still
  ## silent, treat the connection as dead and tear it down so its streams fail over.
  ## Any inbound frame -- not only a PING ACK -- counts as liveness (the reader sets
  ## `sawFrameSinceTick`), so this tracks a live transport, not a responsive app.
  ## Waking on `readerDone` too lets it exit promptly when the connection closes.
  try:
    while mux.alive:
      let interval = mux.keepAliveMs   # read live: config may change it between ticks (#360)
      if interval <= 0:
        # Keepalive disabled (config set it to 0 on a reused mux): idle until the
        # connection closes rather than busy-spinning on a zero-length sleep. A later
        # re-enable spawns a fresh loop via `applyKeepAlive`, so this one can exit.
        mux.keepAliveRunning = false
        break
      # `or`, deliberately not the backend's `withinMs` (issue #468). `or` installs
      # each side with `callback=`, which REPLACES that future's callback list, so
      # however long this loop runs `readerDone` -- a future that lives as long as
      # the connection -- carries exactly one tick callback; `withinMs` appends, so
      # it would leave one spent callback on `readerDone` per tick, forever. The
      # timer this tick loses is only one keepalive interval long and holds nothing
      # but the tick, so there is no retention to slice away either. `close()`
      # depends on the replacing `callback=` not firing again: it sets
      # `mux.alive = false` BEFORE it parks on `readerDone` (no await in between), so
      # a tick that wakes after that breaks out at the check below instead of
      # re-arming the `or` and clearing the continuation `close()` just appended.
      await (sleepAsync(interval) or mux.readerDone)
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
    asyncCheck keepAlive(mux)

proc reader(mux: H2Mux) {.async.} =
  var spent = 0      # bytes read without the read parking since the last turn (#461)
  try:
    while mux.alive:
      let recvFut = be.recvSome(mux.transport)
      if not recvFut.finished: spent = 0   # the read parks: the loop turns anyway
      if mux.h2.goneAway and mux.activeStreams > 0:
        # `withinMs`, not `withTimeout` (issue #468): `withTimeout` does unlink the
        # loser (Nim 2.2.10 clears whichever side lost), but its single timer entry
        # would still sit in the dispatcher's timer heap for the whole 30 s grace
        # after the read won it, once per read on every GOAWAY'd connection.
        # `withinMs` arms the grace in one-second slices, so a spent one is reclaimed
        # within a second of the read landing.
        if not await be.withinMs(recvFut, goAwayGraceMs):        # peer went silent
          # asyncdispatch cannot cancel `recvFut`, so it is still parked on the fd.
          # Closing the transport under it (the teardown below) crashes -- the exact
          # pattern this module's `close` doc warns of. EOF the read via
          # shutdownConn and drain it first, so the fd is closed with no read pending
          # (issue #267; the chronos twin cancels via withTimeout instead).
          be.shutdownConn(mux.transport)
          try: discard await recvFut
          except CatchableError: discard
          break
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
  # The reader exited: the connection died unexpectedly (not a deliberate `close()`,
  # which sets `deliberateClose` first). Each waiter is classified per-stream by
  # `failAll` -> `connDeathError`: a written-but-no-response waiter is the keep-alive
  # race (retryable on a fresh conn), a never-written / REFUSED one is unprocessed.
  mux.failAll("navi: http/2 connection closed")
  try: await be.close(mux.transport)   # the reader owns the transport close
  except CatchableError: discard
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
  asyncCheck reader(mux)
  if keepAliveMs > 0:
    mux.keepAliveRunning = true
    asyncCheck keepAlive(mux)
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
  ## Shut the shared connection down: fail any in-flight streams, wake the
  ## background reader (socket shutdown), and wait for it to exit and close the
  ## transport. Joining the reader (rather than closing the transport out from
  ## under it) avoids leaving it suspended on a dead fd, which crashes at teardown.
  if mux.readerDone.finished: return   # reader already exited (e.g. peer closed)
  mux.deliberateClose = true           # so a woken sink/gated request reports a plain
  mux.alive = false                    # client-close IOError, not a retryable race
  mux.failAll("navi: client closed")
  be.shutdownConn(mux.transport)       # unblock the reader's pending read/write
  # `alive = false` above is set with no await before this park, and that ordering is
  # load-bearing: the keepalive tick races `readerDone` with `or`, whose `callback=`
  # would clear the continuation this `await` appends. See `keepAlive` (issue #468).
  await mux.readerDone                  # it observes EOF, closes the transport, exits
