## Shared HTTP/2 multiplexer body, `include`d by both `h2mux.nim` (asyncdispatch)
## and `h2mux_chronos.nim` (chronos). Everything here is identical across the two
## backends: the includer imports its own async runtime and its backend `Conn`
## (aliased `be`) first, so `Future`, `newFuture`, `await`, `{.async.}` and the
## transport ops resolve per backend. The genuinely backend-specific pieces -- the
## reader's teardown, keepAlive's timer, `newH2Mux`, `close`, and the fire-and-forget
## `fireSend` (forward-declared below) -- live in each includer AFTER this fragment.
##
## Not a standalone module: it references symbols the includer imports, so do not
## `nim check` it directly.
##
## One transport carries many concurrent streams. A single background reader owns
## the transport, feeds received bytes into the sans-io `H2Conn`, sends control
## frames back, and completes each request's per-stream Future as its response
## finishes. Streaming responses (a `sink`) are owned by their own request coroutine
## (`drainDownload`), which acks the receive window per chunk so a slow sink stalls
## only that one stream (backpressure) without blocking the reader or other streams.
##
## Turn budget (issue #461). An `await` on a future that is already finished does
## not return to the event loop on either runtime, so a loop whose steps keep
## completing at once never yields. The mux has two such loops on a fast download:
## the reader, whose `recvSome` keeps completing in place on a TLS socket that
## always has bytes, and the body puller (`readChunk`, behind `each`, `drain`, a sink
## and the WebSocket tunnel), which hands out bytes the reader already queued in
## `recvq` without touching the socket. What that costs is loop TURNS, not time: an
## h2 upload moves one peer window (64 KiB under hypercorn) per event-loop turn in
## which its own reader gets to parse a WINDOW_UPDATE, so next to a download the
## upload's rate is bounded by how many turns the loop takes per byte received. The
## transport's time slice (`backend/fairness`, #462) yields at most once per 2000 us,
## about 500 turns a second however fast the download runs, which caps such an
## upload near 500 x 64 KiB = 32 MB/s (measured: 640 MB in 20 s on the mixed h2
## cell). So both loops give the loop a turn (`yieldTurn`, defined per backend) once
## they have moved `muxTurnBudget` bytes without parking: the turn rate then scales
## with the download instead of the clock. A loop that parks for real resets its
## count, so a transfer the network paces never pays for the extra turn. The
## streamed request body has no budget of its own: its sends go through `sendAll`'s
## slice and it parks on the peer's window anyway.

type
  MuxState = enum
    ## Transport teardown lifecycle (chronos only; asyncdispatch stays `msActive`
    ## throughout, its reader always owning the transport close unconditionally).
    ## A linear progression -- there is no path back to an earlier state:
    ##   msActive          -- connection live, no teardown initiated.
    ##   msClosing         -- chronos `close` has taken over the teardown, so the
    ##                        reader's self-exit path must defer to it (it EOFs the
    ##                        transport via `closeWait` rather than have the reader
    ##                        close it out from under a parked read).
    ##   msTransportClosed -- `be.close(transport)` has been performed. Whichever
    ##                        path (reader self-exit or `close`) reaches this state
    ##                        first owns the single `be.close`; the other sees the
    ##                        state and skips, so the transport's unshared SSL_CTX is
    ##                        never freed twice (issue #314).
    ## Transitions: msActive -> msClosing (chronos `close`); msActive -> msTransportClosed
    ## (reader self-exit wins the close); msClosing -> msTransportClosed (`close` performs
    ## the close). The reader's self-exit teardown runs only from `msActive` -- once
    ## `close` has moved to `msClosing`/`msTransportClosed` the reader defers.
    msActive
    msClosing
    msTransportClosed
  H2Mux* = ref object
    transport: be.Conn
    h2: H2Conn
    waiters: Table[uint32, Future[H2Response]]
    pendingSlots: Deque[Future[void]]  ## requests waiting for a concurrency slot
    sendReady: Table[uint32, seq[Future[void]]]  ## senders parked until the send
                                            ## window drains their queued chunk. A LIST
                                            ## per stream: a tunnel can have two in flight
                                            ## (a user send + the WS keepalive ping), and
                                            ## a single slot would strand one (issue #263)
    pulls: HashSet[uint32]             ## of those, the ones parked in `awaitPull`
    sinkStreams: HashSet[uint32]       ## streams owned by a drainDownload coroutine
                                       ## (their body goes to a sink, not `waiters`)
    trailerCapture: HashSet[uint32]    ## sink streams whose trailers are wanted: the
                                       ## streaming drain otherwise drops them, so
                                       ## `endStream`'s clean-end branch stores this
                                       ## sid's trailers in `capturedTrailers`
    capturedTrailers: Table[uint32, seq[(string, string)]]  ## trailers stored for registered
                                       ## sids (see `captureTrailers`/`takeTrailers`);
                                       ## empty for unregistered or early-stopped streams
    recvq: Table[uint32, Deque[string]]  ## raw body chunks the reader drained per feed,
                                         ## awaiting the drain loop (one entry per feed
                                         ## keeps delivery incremental; bounded by the
                                         ## receive window, whose ack is gated by the sink)
    recvReady: Table[uint32, Future[void]]  ## a sink stream's drain loop waiting for
                                            ## the reader to feed more DATA
    decoders: Table[uint32, CappedDecoder]  ## per-sink-stream decode + size-cap state,
                                            ## created lazily once headers are in
    decompress: bool                   ## decode content-encoding before the sink
    cap: int                           ## DEFAULT max decoded response bytes
                                       ## (`maxResponseBytes` of whoever opened the
                                       ## connection). A request that passes its own
                                       ## `cap` overrides it for its stream alone
                                       ## (see `streamCap`)
    sendTail: Future[void]   ## tail of the serialized send chain
    alive: bool
    deliberateClose: bool    ## set by `close()` before it tears the mux down, so an
                             ## in-flight request woken by the close reports a plain
                             ## client-close `IOError`, not a retryable keep-alive race
    sentStreams: HashSet[uint32]  ## streams whose request frames have finished being
                             ## written to the wire (marked after the requester's send
                             ## completes). A waiter still ABSENT here when the connection
                             ## dies never reached the peer -- its HEADERS were queued
                             ## behind the serialized send chain and never flushed -- so
                             ## it is provably unprocessed (`UnprocessedError`), not the
                             ## ambiguous keep-alive race (see `connDeathError`).
    wireStreams: HashSet[uint32]  ## streams whose first frame has been HANDED TO THE
                             ## TRANSPORT: `send` marks the stream after its last
                             ## cancellable wait (the send chain, the fairness yield)
                             ## and immediately before the write. Only these may be
                             ## RST: a RST_STREAM for a stream whose HEADERS never left
                             ## is a frame on an idle stream, which the peer must treat
                             ## as a connection error (RFC 9113 5.1, 6.4), failing every
                             ## sibling stream. A stream abandoned before this point is
                             ## dropped locally without a frame (see `rstOrDrop`).
    readerDone: Future[void] ## completed once the reader has exited and the
                             ## transport is closed, so `close` can join it
    settingsSeen: Future[void]  ## completed once the peer's initial SETTINGS is seen
                                ## (or the reader exits), so an Extended CONNECT can gate
                                ## on ENABLE_CONNECT_PROTOCOL before sending (RFC 8441)
    readerFut: Future[void]  ## the reader task itself, held so chronos `close` can join
                             ## it (reaping its parked read cleanly). Unused on the
                             ## asyncdispatch backend, whose reader is `asyncCheck`ed.
    state: MuxState          ## transport teardown lifecycle (see `MuxState`). `msClosing`
                             ## tells the reader's self-exit teardown to defer to `close`;
                             ## `msTransportClosed` gates the single `be.close` so it never
                             ## runs twice (a single-bool `closing` flag can't prevent that
                             ## -- the reader may already be parked mid-teardown when `close`
                             ## arrives, and a double `be.close` frees the transport's
                             ## unshared SSL_CTX twice, issue #314). Chronos only; the
                             ## asyncdispatch reader always owns the close, staying msActive.
    keepAliveMs: int            ## PING keepalive interval (0 = off); see `keepAlive`.
                                ## Read live by the `keepAlive` loop each tick and
                                ## re-applied from config on mux reuse (issue #360), so
                                ## a config change takes effect on the next interval.
    keepAliveRunning: bool      ## whether a `keepAlive` loop is currently spawned, so
                                ## reuse can start one (config just enabled keepalive on
                                ## a mux opened with it off) without double-spawning
    sawFrameSinceTick: bool     ## the reader saw an inbound frame since the last
                                ## keepalive tick (any frame proves liveness)
    pingOutstanding: bool       ## a keepalive PING is awaiting any inbound frame
    drainSpent: int             ## body bytes `readChunk` has handed out (across every
                                ## stream on this mux) since a body puller last parked
                                ## or yielded; see the turn budget above (#461)
    readerError: string         ## the reader's terminal exception message, captured
                                ## before its `except CatchableError` swallows the
                                ## reason it exited. Empty for a clean peer EOF; set
                                ## for an internal client exception (a transport read
                                ## error, a runtime fault). Appended to the connection-
                                ## closed failure so a soak can tell peer EOF from a
                                ## client-side fault (otherwise indistinguishable).

proc fireSend(mux: H2Mux, data: string) {.gcsafe, raises: [].}
  ## Fire-and-forget a control-frame send (RST_STREAM from the destructor path).
  ## Defined per backend after the include: `asyncCheck` on asyncdispatch,
  ## `asyncSpawn mux.trySend` on chronos.

proc reapStream(mux: H2Mux, sid: uint32) {.gcsafe, raises: [].}
  ## Forward-declared (defined after the teardown helpers it uses). Tears a half-open
  ## stream off a still-healthy connection -- RST it, drop bookkeeping, release the
  ## slot -- when a request's send/produce phase raises (issue #261) or dispatch finds
  ## its waiter cancelled (issue #262), so a failure never strands a concurrency slot.

proc isCancellation(e: ref CatchableError): bool {.gcsafe, raises: [].}
  ## Whether `e` is a structured cancellation (a chronos `CancelledError`), so the
  ## send-phase except blocks re-raise it untouched instead of reclassifying it as a
  ## keep-alive race. Defined per backend after the include: asyncdispatch has no
  ## cancellation so it is always false there; chronos checks `e of CancelledError`.

proc chainWait(prev: Future[void]): Future[void] {.gcsafe, raises: [].}
  ## The wait for the previous link of the send chain, defined per backend after the
  ## include. It must not OWN `prev`: on chronos a cancelled sender's `await prev`
  ## would cancel the previous sender's link, the sender queued behind would start
  ## while that previous send is still parked before its write, and the two would
  ## reach the wire out of order (new stream ids must rise, RFC 9113 5.1.1).

proc releaseLink(prev, mine: Future[void]) {.gcsafe, raises: [].}
  ## Complete a sender's link `mine` of the send chain, never before `prev`: a sender
  ## cancelled on `chainWait` hands its link over to `prev` (defined per backend).

const goAwayGraceMs = 30_000
  ## After a GOAWAY the peer promises (via last-stream-id) to finish the covered
  ## streams, so the reader keeps waiting for their responses. Bound that wait with
  ## a generous idle grace (reset on each datagram), so a peer that sends GOAWAY and
  ## then neither delivers nor closes cannot hang in-flight requests forever.

const h2KeepAlivePayload = "navi-kpa"   # 8 opaque PING bytes; any inbound frame answers

const muxTurnBudget = beapi.naviReadBufSize
  ## Bytes the mux reader, or the body pullers together, may move without parking
  ## before yielding the event loop a turn (issue #461; see the module doc). One
  ## socket read buffer, so each loop yields about once per read's worth. Larger
  ## budgets measured proportionally worse for the other work on the loop (the mixed
  ## soak's upload, requests, ws and sse slices).

proc activeStreams(mux: H2Mux): int =
  ## Streams counting against the peer's MAX_CONCURRENT_STREAMS: buffered
  ## (`waiters`) plus streaming (`sinkStreams`).
  mux.waiters.len + mux.sinkStreams.len

proc releaseSlot(mux: H2Mux) =
  ## Wake one request waiting on MAX_CONCURRENT_STREAMS (a stream just freed up).
  while mux.pendingSlots.len > 0:
    let s = mux.pendingSlots.popFirst()
    if not s.finished:
      s.complete()
      break

proc streamCap(mux: H2Mux, sid: uint32): int =
  ## The decoded-body cap for `sid`: the cap the REQUEST registered on its own stream,
  ## or the connection's default for a stream that registered none (a tunnel, or an
  ## internal open). A shared connection outlives the request that opened it, and
  ## `maxResponseBytes` is live configuration a caller may change between requests, so
  ## the cap is a property of the stream rather than of the connection it rides
  ## (#466). It is kept in the sans-io connection's own stream state
  ## (`setStreamMaxBody`), which already dies with the stream, rather than in a second
  ## table here that would have to be pruned in lockstep with it.
  let own = mux.h2.streamMaxBody(sid)
  if own >= 0: own else: mux.cap

proc resetError(mux: H2Mux, sid: uint32): ref CatchableError {.gcsafe, raises: [].} =
  ## The exception a RST_STREAM maps to, classified from the recorded stream flags:
  ## oversize -> ResponseTooLargeError, provably-unprocessed -> UnprocessedError
  ## (retryable), else a generic reset. Read the flags before `takeResponse` clears
  ## them. Shared by every reset path (reader dispatch, header-wait, body read).
  if mux.h2.streamTooLarge(sid):
    newException(ResponseTooLargeError, "navi: response exceeded maxResponseBytes")
  elif mux.h2.streamUnprocessed(sid):
    newException(UnprocessedError, "navi: http/2 request not processed")
  else:
    newException(IOError, "navi: http/2 stream reset")

proc rstOrDrop(mux: H2Mux, sid: uint32, onWire: bool): string =
  ## Drop an abandoned stream from the connection state and return the RST_STREAM
  ## (CANCEL) to send, or "" when the stream never reached the transport (`onWire`:
  ## it was in `wireStreams`, read by the caller before it cleared the stream's
  ## bookkeeping). A stream whose HEADERS never left is idle to the peer, and a
  ## RST_STREAM on an idle stream is a connection error (RFC 9113 6.4): every other
  ## stream on the mux would die with it. Dropping it locally is enough; its id is
  ## simply never used (a later, higher stream id closes it implicitly, 5.1.1).
  if onWire:
    result = mux.h2.resetStream(sid)
  else:
    discard mux.h2.takeResponse(sid)

proc detachSink(mux: H2Mux, sid: uint32) =
  ## Drop a sink stream that failed while its response headers were still awaited
  ## (connection closed, stream reset, or gone-away-unprocessed): remove its
  ## bookkeeping and drop the stream via `takeResponse` -- no RST, since it is
  ## already dead or the peer has gone away -- and release its concurrency slot.
  mux.sinkStreams.excl sid
  mux.trailerCapture.excl sid
  mux.sentStreams.excl sid
  mux.wireStreams.excl sid
  mux.recvq.del(sid)
  discard mux.h2.takeResponse(sid)
  mux.releaseSlot()

proc dispatch(mux: H2Mux) =
  ## Resolve any buffered streams that finished after the latest feed. Streaming
  ## (`sink`) streams are not in `waiters`; their own drain coroutine handles them.
  var done: seq[uint32]
  for sid in mux.waiters.keys: done.add sid
  for sid in done:
    let fut = mux.waiters[sid]
    if fut.finished:
      # On chronos a guard timeout / CancelToken can cancel the waiter while
      # `request` is parked at `await fut`, marking it finished(cancelled). Skipping
      # it would leak its stream + slot on every pass; after maxConcurrentStreams
      # cancellations every new request to the origin parks forever. Reap it: RST the
      # stream and release the slot (issue #262). asyncdispatch never cancels, so a
      # finished waiter here is always a cancellation.
      mux.reapStream(sid)
      continue
    if mux.h2.streamReset(sid):
      let err = mux.resetError(sid)          # classify before takeResponse clears flags
      discard mux.h2.takeResponse(sid)
      mux.waiters.del(sid)
      mux.sentStreams.excl sid
      mux.wireStreams.excl sid
      mux.releaseSlot()
      fut.fail(err)
    elif mux.h2.streamEnded(sid):
      let lengthBad = mux.h2.streamLengthMismatch(sid)   # before takeResponse drops it
      let resp = mux.h2.takeResponse(sid)
      mux.waiters.del(sid)
      mux.sentStreams.excl sid
      mux.wireStreams.excl sid
      mux.releaseSlot()
      if lengthBad: fut.fail(newException(IOError, bodyLengthErr))  # body != Content-Length
      else: fut.complete(resp)
    elif mux.h2.goneAway and mux.h2.streamUnprocessed(sid):
      # Above GOAWAY's last-stream-id: the peer will not process it, so fail it as
      # retryable. A stream at or below last-stream-id stays in `waiters` to finish
      # (RFC 9113 6.8: the peer may still deliver it); the reader keeps running until
      # it ends, or `failAll` fails it on the real connection close.
      mux.waiters.del(sid)
      mux.sentStreams.excl sid
      mux.wireStreams.excl sid
      mux.releaseSlot()
      fut.fail(newException(UnprocessedError, "navi: http/2 request not processed"))

proc uploading*(mux: H2Mux, sid: uint32): bool =
  ## Whether `sid`'s request body is still wanted. A stream that was dropped (its
  ## response completed, it was reset, or the caller abandoned it) is gone from the
  ## connection, where `streamDone` reads false and `sendDrained` true, so an upload
  ## loop that asked only those would go on pulling its producer to the end for nothing.
  mux.alive and (sid in mux.sinkStreams or sid in mux.waiters) and
    not mux.h2.streamDone(sid)

proc wakeSenders(mux: H2Mux) =
  ## Wake streaming uploads / tunnel sends whose queued chunk has drained onto the
  ## wire (the reader released a window-blocked tail on WINDOW_UPDATE), or whose
  ## stream is finished/gone, so they pull the next chunk or stop. Each stream's
  ## waiters are a list -- a tunnel can have two parked at once (issue #263) -- and
  ## all are woken; each re-checks its own condition on resume.
  var wake: seq[uint32]
  for sid, futs in mux.sendReady:
    if sid in mux.pulls:              # waits for its producer, not for the window
      if not mux.uploading(sid): wake.add sid
    elif not mux.alive or mux.h2.goneAway or mux.h2.sendDrained(sid) or
        mux.h2.streamEnded(sid):
      wake.add sid
  for sid in wake:
    let futs = mux.sendReady[sid]
    mux.sendReady.del(sid)
    for r in futs:
      if not r.finished: r.complete()

proc clearSendReady(mux: H2Mux, sid: uint32) =
  ## Complete and drop every sender parked on `sid` (they re-check state and exit),
  ## for the stream-teardown paths. Never strand a parked send future.
  var futs: seq[Future[void]]
  if not mux.sendReady.pop(sid, futs): return
  for r in futs:
    if not r.finished: r.complete()

proc wakeRecver(mux: H2Mux, sid: uint32) =
  ## Complete and drop `sid`'s parked reader (a `readChunk`), so a teardown racing an
  ## in-flight read does not strand it: `wakeRecvers` only iterates `sinkStreams`, so
  ## once the stream is pulled from that set the parked future is otherwise unreachable
  ## by every wakeup (issue #267). The woken `readChunk` re-checks state and exits.
  let r = mux.recvReady.getOrDefault(sid, nil)
  if r != nil and not r.finished: r.complete()
  mux.recvReady.del(sid)

proc waitSendable(mux: H2Mux, sid: uint32) {.async.} =
  ## Park until `sid`'s queued send drains onto the wire (or the stream/connection
  ## is gone). Multiple senders may park on one stream, so waiters are a per-stream
  ## list (issue #263). There is no yield between the state check and registering, so
  ## the reader (which runs only while we await) cannot slip a wake in: no lost wake.
  if mux.h2.sendDrained(sid) or mux.h2.streamDone(sid) or not mux.alive: return
  let ready = newFuture[void]("h2mux.sendready")
  if not mux.sendReady.hasKey(sid): mux.sendReady[sid] = @[]
  mux.sendReady[sid].add ready
  await ready

proc reapStream(mux: H2Mux, sid: uint32) {.gcsafe, raises: [].} =
  ## RST the live stream (so the peer frees its side; only if its first frame reached
  ## the transport, see `wireStreams`), drop all per-stream
  ## bookkeeping, wake anything parked on it, and release its concurrency slot.
  ## Handles both a buffered waiter and a sink stream (the absent-key ops are no-ops),
  ## so it serves the send-phase failure (#261) and the cancelled-waiter reap (#262).
  ## Best-effort teardown: fully non-raising so it can run from the reader's dispatch
  ## (chronos, strict raises) and the async request paths alike -- completing a future
  ## can raise on asyncdispatch, and there is nothing useful to do with that here.
  try:
    let onWire = sid in mux.wireStreams
    mux.waiters.del(sid)
    mux.sinkStreams.excl sid
    mux.trailerCapture.excl sid
    mux.sentStreams.excl sid
    mux.wireStreams.excl sid
    mux.recvq.del(sid)
    mux.clearSendReady(sid)
    mux.wakeRecver(sid)                              # wake a parked reader; it re-checks
    mux.decoders.del(sid)
    if mux.alive:
      let rst = mux.rstOrDrop(sid, onWire)   # never RST a stream the peer never saw
      if rst.len > 0: mux.fireSend(rst)
    else:
      discard mux.h2.takeResponse(sid)
    mux.releaseSlot()
  except Exception:
    discard

proc queueBody(mux: H2Mux, sid: uint32) =
  ## Move the body the connection holds for sink stream `sid` into its `recvq`.
  let raw = mux.h2.takeBody(sid)
  if raw.len > 0:
    if not mux.recvq.hasKey(sid): mux.recvq[sid] = initDeque[string]()
    mux.recvq[sid].addLast(raw)

proc queueBodies(mux: H2Mux) =
  ## Move each sink stream's newly-arrived body out of the connection into its
  ## `recvq` as one discrete chunk per feed. Draining the connection per feed keeps
  ## its buffer small and keeps delivery incremental: the drain pops chunks one at a
  ## time, so a fast reader can't collapse the whole body into a single sink call.
  ## Non-blocking (no sink here); the receive window still gates memory via ackRecv.
  for sid in mux.sinkStreams: mux.queueBody(sid)

proc wakeRecvers(mux: H2Mux) =
  ## Wake every sink stream's drain loop so it re-checks its queue and the
  ## connection: new DATA may be queued, the stream may have ended/reset, or the
  ## connection may be gone. Spurious wakes are fine -- the drain loop re-checks.
  for sid in mux.sinkStreams:
    let r = mux.recvReady.getOrDefault(sid, nil)
    if r != nil and not r.finished: r.complete()

proc withReaderReason(mux: H2Mux, msg: string): string {.gcsafe, raises: [].} =
  ## Append the reader's captured terminal exception message, if any, so a connection
  ## death that came from an internal client fault (a transport read error, a runtime
  ## fault) is distinguishable from a clean peer EOF in the surfaced error -- the
  ## reader's terminal `except CatchableError` otherwise swallows the reason entirely.
  ## A clean EOF leaves `readerError` empty, so the message is returned unchanged
  ## (tests matching the bare text keep passing).
  if mux.readerError.len > 0: msg & " (reader: " & mux.readerError & ")"
  else: msg

proc connDeathError(mux: H2Mux, sid: uint32, msg: string,
                    attemptedWrite = false): ref CatchableError {.gcsafe, raises: [].} =
  ## The one classifier for a connection death observed by an in-flight stream `sid`
  ## (a buffered `waiter` in `failAll`, the sink/gated header-wait in
  ## `sendAndReadHeaders`, and the send-phase except blocks). Precedence, highest first:
  ##   * a DELIBERATE client close (`close()`) -- everything is a plain `IOError`; the
  ##     client tore the connection down, nothing is retryable on a fresh one.
  ##   * a connection PROTOCOL error (`connError`) -- a plain `IOError` carrying the
  ##     connError text: framing was violated, not a safe unprocessed-race replay.
  ##   * a PROVEN-unprocessed peer signal (`streamUnprocessed` -- RST REFUSED_STREAM or a
  ##     stream above GOAWAY's last id) -- `UnprocessedError`, retryable for any method.
  ##   * a terminal RST_STREAM (non-REFUSED) -- `resetError` (a plain reset, oversize, or
  ##     an unprocessed the line above already caught): the peer may have processed it.
  ##   * the request was NEVER WRITTEN (`sid notin sentStreams`) -- its HEADERS were still
  ##     queued behind the serialized send chain and never hit the wire, so it is provably
  ##     unprocessed (`UnprocessedError`), retryable for any method. Suppressed when
  ##     `attemptedWrite` is set (the caller's send RAISED mid-write): bytes may have gone
  ##     out partially, which is ambiguous, so it falls through to the race below rather
  ##     than claiming a proof of non-processing it does not have.
  ##   * a response BEGAN (`responseBegan` -- final or a 1xx interim) -- a plain `IOError`:
  ##     the peer demonstrably started responding, so a replay could double-apply.
  ##   * else -- the ambiguous keep-alive race: request written (or partially written), no
  ##     response began. `KeepAliveRaceError` (an `IOError` subtype, same `msg`) so the
  ##     retry layer may replay it (idempotent, or any method with an Idempotency-Key).
  if mux.deliberateClose:
    return newException(IOError, msg)
  if mux.h2.connError.len > 0:
    return newException(IOError, "navi: http/2 " & mux.h2.connError)
  if mux.h2.streamUnprocessed(sid):
    return newException(UnprocessedError, "navi: http/2 request not processed")
  if mux.h2.streamReset(sid):
    return mux.resetError(sid)
  if not attemptedWrite and sid notin mux.sentStreams:
    return newException(UnprocessedError, "navi: http/2 request not processed")
  if mux.h2.responseBegan(sid):
    return newException(IOError, mux.withReaderReason(msg))
  newException(KeepAliveRaceError, mux.withReaderReason(msg))

proc failAll(mux: H2Mux, msg: string) =
  ## Fail every in-flight buffered waiter, classifying each per-stream via
  ## `connDeathError`: a deliberate client close or a connection PROTOCOL error is a
  ## plain `IOError`; a proven-unprocessed / never-written waiter is `UnprocessedError`;
  ## a terminal reset is the reset error; a waiter that had begun receiving a response is
  ## a plain `IOError`; and a waiter written but with no response begun is the ambiguous
  ## keep-alive race (`KeepAliveRaceError`, retryable idempotent / with an Idempotency-
  ## Key). Raceability is computed inside `connDeathError` from `deliberateClose` +
  ## `connError`, so a caller no longer passes a `preHeadersUnprocessed` flag: `close()`
  ## sets `deliberateClose` first (its waiters stay plain IOError), while the reader's
  ## self-exit leaves it false (its written-but-no-response waiters become the race).
  mux.alive = false
  for sid, fut in mux.waiters:
    if not fut.finished:
      fut.fail(mux.connDeathError(sid, msg))
  mux.waiters.clear()
  while mux.pendingSlots.len > 0:                 # wake blocked requests; they see
    let s = mux.pendingSlots.popFirst()           # `not alive` and raise
    if not s.finished: s.complete()
  mux.wakeSenders()                               # unblock in-flight streaming uploads
  mux.wakeRecvers()                               # unblock in-flight sink drains

proc send(mux: H2Mux, data: string, sid = 0'u32) {.async.} =
  ## Serialize writes (chained on the previous send) so concurrent streams don't
  ## interleave frame bytes on the wire. `sid` names the stream whose frames `data`
  ## carries (0: none, or not the first frame); it is recorded in `wireStreams` once
  ## nothing can stop the write any more, so a cancelled request is RST only when the
  ## peer can have seen it.
  ##
  ## Every cancellable wait comes BEFORE that record: the chain wait and the fairness
  ## yield (#462), which runs here rather than inside `sendAll` (`fair = false`) for
  ## exactly that reason. A cancellation that lands inside the transport write itself
  ## counts as on the wire: a torn frame breaks the connection either way, and chronos
  ## may still flush bytes it had queued.
  ##
  ## DATA frames in `data` already debited the send windows when they were framed. A
  ## cancellation on one of those waits means the peer never sees them, so their
  ## credit is refunded (`refundUnsent`); otherwise the connection window would lose
  ## those bytes for good.
  if data.len == 0: return
  let prev = mux.sendTail
  let mine = newFuture[void]("h2mux.send")
  mux.sendTail = mine
  # `await prev` must be INSIDE the try: on chronos a cancellation (guard timeout,
  # CancelToken, SSE withTimeout) can land while we are parked here, and `mine` is
  # already installed as `sendTail`. If it were not completed on that path, every
  # later send on the connection would chain behind it forever (issue #258).
  var handed = false
  try:
    if prev != nil and not prev.finished:
      await chainWait(prev)        # chronos: a cancel here leaves `prev` alone
      sliceRestart()               # really parked: the loop ran, a fresh slice
    await be.fairYield()
    if sid != 0'u32: mux.wireStreams.incl sid
    handed = true                  # sendAll issues the write before it can suspend
    await be.sendAll(mux.transport, data, fair = false)
  finally:
    if not handed: mux.h2.refundUnsent(data)   # cancelled before the write
    releaseLink(prev, mine)        # never ahead of `prev`, even when cancelled

proc canReuse*(mux: H2Mux): bool = mux.alive and mux.h2.canReuse

proc streamBody(mux: H2Mux, sid: uint32, bodyStream: BodyProducer,
                trailers: seq[(string, string)] = @[]) {.async.} =
  ## Send DATA frames pulled from `bodyStream`, pulling the next chunk only once the
  ## previous one has drained onto the wire (the reader releases window-blocked bytes
  ## on WINDOW_UPDATE and wakes us), so buffered upload memory stays ~one chunk.
  ## END_STREAM rides the final frame via `finishSend` (a trailing HEADERS block when
  ## `trailers` is set). Each chunk goes through `send`, whose `sendAll` yields the
  ## event loop a turn once the thread's I/O has run a whole fairness slice (#462), so
  ## a fast producer on a wide peer window cannot hold the loop.
  while mux.uploading(sid):
    if mux.h2.sendDrained(sid):
      # single-threaded client; the producer need not be gcsafe (see engine).
      var chunk: string
      {.cast(gcsafe).}: chunk = bodyStream()
      if chunk.len == 0:
        await mux.send(mux.h2.finishSend(sid, trailers))
        break
      await mux.send(mux.h2.queueSend(sid, chunk))
    else:
      await mux.waitSendable(sid)

proc awaitPull(mux: H2Mux, sid: uint32, pull: Future[string]) {.async.} =
  ## Wait for a producer's chunk, but no longer than the stream wants one: a server that
  ## answered, reset the stream or went away must not have to wait for the next chunk
  ## before the caller learns of it. An unfinished pull is cancelled (chronos).
  if pull.finished: return
  onPulled(pull, mux.clearSendReady(sid))
  try:
    while not pull.finished and mux.uploading(sid):
      let ready = newFuture[void]("h2mux.pull")
      mux.sendReady.mgetOrPut(sid, @[]).add ready
      mux.pulls.incl sid
      await ready
  finally:
    mux.pulls.excl sid
    if not pull.finished: dropPull(pull)

proc streamBodyAsync(mux: H2Mux, sid: uint32, producer: be.AsyncBodyProducer,
                     trailers: seq[(string, string)] = @[]) {.async.} =
  ## Like `streamBody`, but the body source is an awaited producer: each chunk is
  ## pulled with `await producer()` (so producing a chunk can itself await), sent
  ## only once the previous one has drained onto the wire (window-gated, so buffered
  ## upload memory stays ~one chunk). "" ends the body; END_STREAM rides the final
  ## frame via `finishSend` (a trailing HEADERS block when `trailers` is set). As in
  ## `streamBody`, the transport's fairness slice bounds a run of sends that never
  ## park (#462).
  while mux.uploading(sid):
    if mux.h2.sendDrained(sid):
      # The producer is a bare closure (no chronos raises annotation); navi's contract
      # is it raises at most CatchableError. Discharge chronos's strict effects here.
      var chunk: string
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          let pull = producer()
          await mux.awaitPull(sid, pull)
          if not pull.finished: break          # nobody to send it to any more
          chunk = await pull
      if chunk.len == 0:
        await mux.send(mux.h2.finishSend(sid, trailers))
        break
      await mux.send(mux.h2.queueSend(sid, chunk))
    else:
      await mux.waitSendable(sid)

type
  MuxUploadSource* = proc(): Future[string] {.closure, gcsafe.}
    ## The next body chunk of a duplex upload, "" at end of body.
  MuxUploadTrailers* = proc(): seq[(string, string)] {.closure, gcsafe,
                                                      raises: [CatchableError].}
    ## The trailer fields, asked for once the source has ended.

proc uploadBody*(mux: H2Mux, sid: uint32, source: MuxUploadSource,
                 trailers: MuxUploadTrailers): Future[bool] {.async.} =
  ## Send the body of a stream opened with `openRequest(headOnly = true)`, for a caller
  ## that reads the response at the same time (`stream()` with a request body). Window-
  ## gated like `streamBodyAsync`. Returns whether the whole body, END_STREAM included,
  ## was sent; false when the stream ended or was dropped first, in which case the
  ## source is not pulled again. Raises what `source`/`trailers` raise, with the stream
  ## left for the caller to drop (`dropStream` resets it, so the peer sees an aborted
  ## request rather than a complete one).
  while mux.uploading(sid):
    if not mux.h2.sendDrained(sid):
      await mux.waitSendable(sid)
      continue
    var chunk: string
    {.cast(raises: [CatchableError]).}:
      chunk = await source()
    if not mux.uploading(sid): return false    # it ended while the source was producing
    if chunk.len > 0:
      await mux.send(mux.h2.queueSend(sid, chunk))
      continue
    let last = mux.h2.finishSend(sid, trailers())   # nothing queued: it all fits
    let complete = mux.h2.sendComplete(sid)
    await mux.send(last)
    return complete
  return false

proc endStream(mux: H2Mux, sid: uint32) =
  ## Free a sink stream's per-stream state once it is done (or errored), and release
  ## its concurrency slot so a request parked on MAX_CONCURRENT_STREAMS can proceed.
  ## Idempotent: called at the end of `readChunk` and again if a sink error unwinds
  ## through the drain loop, so the slot is released only on the call that actually
  ## removes the stream (guarded by `wasActive`) -- never twice.
  let wasActive = sid in mux.sinkStreams
  let onWire = sid in mux.wireStreams
  mux.recvReady.del(sid)
  mux.recvq.del(sid)
  mux.sinkStreams.excl sid
  mux.sentStreams.excl sid
  mux.wireStreams.excl sid
  mux.clearSendReady(sid)      # a request body still being sent (`uploadBody`) stops
  mux.decoders.del(sid)
  if wasActive and mux.alive and not mux.h2.streamEnded(sid) and
     not mux.h2.streamReset(sid):
    # Error unwind (the sink raised, or the content decoder failed on corrupt input)
    # before the stream finished: the server still thinks the stream is live and can
    # send up to a full stream window of discarded DATA, then stalls forever, leaking
    # a server-side zombie stream per abort on a pooled connection (issue #260). RST
    # it (also drops the stream locally) instead of a silent takeResponse.
    let rst = mux.rstOrDrop(sid, onWire)
    if rst.len > 0: mux.fireSend(rst)
  else:
    # Clean end: the streaming drain normally discards the response (and its trailers).
    # A registered sid (captureTrailers) wants them kept, so stash them before dropping.
    let resp = mux.h2.takeResponse(sid)
    if sid in mux.trailerCapture and resp.trailers.len > 0:
      mux.capturedTrailers[sid] = resp.trailers
  mux.trailerCapture.excl sid
  if wasActive: mux.releaseSlot()

proc readChunk*(mux: H2Mux, sid: uint32): Future[string] {.async.} =
  ## Pull one decoded body chunk of the sink stream `sid`, or "" once the stream
  ## ends (dropping the stream). Raises on reset / oversized / unprocessed / gone.
  ## The per-stream decoder lives in `mux.decoders`. The gated receive window is
  ## acked per chunk, so a slow puller backpressures the peer. Runs concurrently
  ## with the reader, which wakes `recvReady[sid]` when new DATA lands or the stream
  ## finishes.
  ##
  ## A dead connection does not discard what the reader already queued: a peer that
  ## sends a whole response and then closes (a recycled keep-alive connection, a
  ## graceful shutdown) or a tunnel peer whose last frames are a WebSocket Close must
  ## still hand every queued byte to the consumer, who may be anywhere in the queue
  ## when the reader sees the EOF (the turn budget's yield lets it run mid-drain).
  ## The queue is drained first; a stream that ended cleanly then ends as usual, and
  ## only one that did not raises "connection closed". A deliberate `close()` is the
  ## client's own teardown and still raises at once.
  try:
    while true:
      # The reader feeds a read into the connection, then may await a send (its
      # acks) before `queueBodies` moves the body over; a read that carried a
      # stream's last DATA and END_STREAM leaves the stream ended with that body
      # still in the connection. A pull that ran in that window (the send parked:
      # an IOCP write on Windows, a busy send chain) saw "ended, queue empty" and
      # ended the stream without its tail, and a reader that died in that send
      # never moved it at all. Take whatever the connection holds first.
      if sid in mux.sinkStreams: mux.queueBody(sid)
      if not mux.alive:
        let queued = mux.recvq.hasKey(sid) and mux.recvq[sid].len > 0
        let endedClean = mux.h2.streamEnded(sid) and not mux.h2.streamReset(sid)
        if mux.deliberateClose or not (queued or endedClean):
          raise newException(IOError, "navi: http/2 connection closed")
      if sid notin mux.sinkStreams:
        # A concurrent abandon/dropStream/close pulled this stream out of sinkStreams
        # while we were parked (it wakes us via wakeRecver). Detect the removal and
        # exit instead of re-parking on a future no wakeup can reach (issue #267).
        raise newException(IOError, "navi: http/2 stream closed")
      if mux.h2.streamReset(sid):
        raise mux.resetError(sid)     # the except below drops the stream
      if mux.recvq.hasKey(sid) and mux.recvq[sid].len > 0:
        if mux.drainSpent >= muxTurnBudget:
          # The pullers on this mux have taken a read's worth of body without once
          # waiting for the reader: give the event loop a turn before the next chunk,
          # so other connections' readers and writers (an upload's WINDOW_UPDATE) run
          # once per read's worth of download, not once per fairness slice (#461; the
          # slice never sees this loop anyway, since it pops queued bytes without a
          # read). The stream may have changed meanwhile: re-check from the top.
          mux.drainSpent = 0
          await yieldTurn()
          sliceRestart()           # the loop just turned: the transport's slice too
          continue
        var raw = mux.recvq[sid].popFirst()
        let rawLen = raw.len   # window is acked by raw (wire) bytes, captured before the move
        mux.drainSpent += rawLen
        if not mux.decoders.hasKey(sid):
          # The cap is the REQUESTING client's, not the connection's: a shared mux
          # serves callers with different `maxResponseBytes`, and an `sse()` stream
          # on it must stay uncapped (#466).
          mux.decoders[sid] = initCappedDecoder(mux.decompress, mux.streamCap(sid))
        var decoded: string
        # CappedDecoder enforces the decoded-size cap (and truncation) here, matching
        # the sync single-connection h2 path -- a bare StreamDecoder let a compression
        # bomb bypass maxResponseBytes on this (default async/chronos) path.
        mux.decoders.withValue(sid, cd):
          decoded = cd[].feed(raw,
            if cd[].encodingResolved: "" else: mux.h2.respHeader(sid, "content-encoding"))
        let ack = mux.h2.ackRecv(sid, rawLen)          # replenish window: gated by the puller
        if mux.alive and ack.len > 0:
          try:
            await mux.send(ack)
          except CatchableError as e:
            # The transport failed under the ack. For a stream that already ended
            # cleanly every byte is here: deliver the chunk (it is off the queue)
            # rather than lose it, and let the next calls drain the rest. Any other
            # stream still needs the connection, so its failure stands.
            if isCancellation(e) or not mux.h2.streamEnded(sid) or
               mux.h2.streamReset(sid):
              raise
        if decoded.len > 0: return decoded
        continue                                     # decoder buffered input; pull more
      if mux.h2.streamEnded(sid):                    # ended and the queue is drained
        if mux.h2.streamLengthMismatch(sid):         # body != declared Content-Length
          raise newException(IOError, bodyLengthErr) # the except below drops the stream
        if mux.decoders.hasKey(sid) and not mux.decoders[sid].streamComplete:
          raise newException(IOError, truncatedBodyErr)  # compressed stream cut short
        mux.endStream(sid)
        return ""
      if mux.h2.goneAway and mux.h2.streamUnprocessed(sid):
        # Above last-stream-id: not processed, retryable. At or below it, fall through
        # and keep pulling -- the peer may still deliver more body / END_STREAM, and a
        # real close raises "connection closed" via the `not mux.alive` check above.
        raise newException(UnprocessedError, "navi: http/2 request not processed")
      # Nothing pending and not finished: wait for the reader to feed more. There is
      # no yield between the checks above and registering here, so the reader (which
      # runs only while we await) cannot slip a wake in between -- no lost wakeup.
      let ready = newFuture[void]("h2mux.recv")
      mux.recvReady[sid] = ready
      mux.drainSpent = 0                             # parking: the loop turns anyway
      await ready
      mux.recvReady.del(sid)
  except CatchableError:
    mux.endStream(sid)
    raise

proc drainDownload*(mux: H2Mux, sid: uint32, sink: BodySink): Future[void] {.async.} =
  ## Own a streaming (`sink`) stream: pull chunks and `await` them into the sink (so
  ## the peer is paced by the sink -- backpressure) until the stream ends. Terminal
  ## cleanup and errors are `readChunk`'s; a sink error also drops the stream.
  try:
    while true:
      let c = await mux.readChunk(sid)
      if c.len == 0: break
      # single-threaded client; the sink need not be gcsafe (see engine). `c` is a
      # native `string`, moved into the sink's async env with no copy. The sink is a
      # bare closure (portable to js), so it carries no chronos raises annotation;
      # navi's contract is that it raises at most CatchableError -- assert that here.
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          await sink(c)
  except CatchableError:
    mux.endStream(sid)                # sink raised: readChunk returned, so clean up
    raise                            # (endStream releases the slot)

proc respSnapshot*(mux: H2Mux, sid: uint32): H2Response =
  ## Status + headers of a stream whose headers are in, without dropping it (the
  ## body is still to be drained). For the pull-based streaming handle.
  mux.h2.respSnapshot(sid)

proc captureTrailers*(mux: H2Mux, sid: uint32) =
  ## Register `sid` so `endStream`'s clean-end branch stashes its trailers (which the
  ## streaming drain otherwise drops) for a later `takeTrailers`. The registration ends
  ## with the stream; captured trailers stay until taken, so whoever registers takes them
  ## however the read ends.
  mux.trailerCapture.incl sid

proc takeTrailers*(mux: H2Mux, sid: uint32): seq[(string, string)] =
  ## Pop the trailers captured for `sid` (empty for an unregistered or early-stopped
  ## stream). Called once after a full `drainDownload`.
  if mux.capturedTrailers.hasKey(sid):
    result = mux.capturedTrailers[sid]
    mux.capturedTrailers.del(sid)

proc openRequest*(mux: H2Mux, headers: seq[(string, string)], body: string,
                  bodyStream: BodyProducer = nil,
                  trailers: seq[(string, string)] = @[], headOnly = false,
                  asyncStream: be.AsyncBodyProducer = nil,
                  cap = -1): Future[uint32] {.async.} =
  ## Open a sink stream and send the request; return the stream id without waiting for
  ## the response (`awaitRespHeaders` does that). The stream is in `sinkStreams` (gated
  ## receive window), so buffered body is bounded until the drain acks it.
  ##
  ## `headOnly` sends the header block WITHOUT END_STREAM and streams no body, so the
  ## send side stays open: for a body sent while the response is read (`uploadBody`)
  ## and for a tunnel's full-duplex DATA (`tunnelSend`, RFC 8441 Extended CONNECT).
  ##
  ## `cap` is the REQUESTING client's `maxResponseBytes`, applied to this stream alone
  ## (#466): the connection outlives the request that opened it and the cap is live
  ## configuration, so it cannot be a property of the connection. -1 inherits the
  ## connection's default.
  if not mux.alive:                        # died between the router's canReuse check and
    raise newException(UnprocessedError,   # here (TOCTOU): the request was NEVER sent on
      "navi: http/2 request not processed") # this connection -> provably unprocessed
  while mux.alive and mux.activeStreams >= mux.h2.maxConcurrentStreams:
    let slot = newFuture[void]("h2mux.slot")
    mux.pendingSlots.addLast(slot)
    await slot
  if not mux.alive:                        # closed while parked on a concurrency slot:
    raise newException(UnprocessedError,   # still never sent, still provably unprocessed
      "navi: http/2 request not processed")
  if mux.h2.goneAway:       # a GOAWAY landed while we waited: opening a new stream now
    raise newException(UnprocessedError,   # would break RFC 9113 6.8 (peer PROTOCOL_ERRORs
      "navi: http/2 request not processed") # and drops the conn). Retry on a fresh conn.
  if mux.h2.nextStreamExhausted:   # 2^31 stream ids used (RFC 9113 5.1.1): opening one
    raise newException(UnprocessedError,   # more would alias an old id. Retry on a fresh
      "navi: http/2 request not processed") # connection; canReuse already retires this one.
  let sid = mux.h2.openStream()
  if cap >= 0: mux.h2.setStreamMaxBody(sid, cap)   # this requester's cap, not the conn's
  mux.h2.setSinkMode(sid)                 # gate the receive window; drainDownload acks it
  mux.sinkStreams.incl sid
  try:
    if headOnly:
      await mux.send(mux.h2.encodeRequestHead(sid, headers), sid)   # no END_STREAM: send side open
    elif asyncStream != nil:
      await mux.send(mux.h2.encodeRequestHead(sid, headers), sid)
      await mux.streamBodyAsync(sid, asyncStream, trailers)
    elif bodyStream != nil:
      await mux.send(mux.h2.encodeRequestHead(sid, headers), sid)
      await mux.streamBody(sid, bodyStream, trailers)
    else:
      await mux.send(mux.h2.encodeRequest(sid, headers, body, trailers), sid)
    mux.sentStreams.incl sid              # request fully on the wire (see connDeathError)
  except CatchableError as e:
    # The send raised at WRITE time (a transport OSError/AsyncStreamError), or the user's
    # BodyProducer raised. A genuine cancellation (chronos guard timeout / CancelToken) is
    # NOT a keep-alive race: reap and re-raise it untouched. Otherwise, re-raising the raw
    # transport error would hand the retry layer something it does not recognize (neither
    # KeepAliveRaceError nor UnprocessedError) and it would decline the replay. Classify
    # BEFORE reapStream clears the per-stream flags (`attemptedWrite`: bytes may have gone
    # out partially, so an unmarked stream is the ambiguous race, not a proof of
    # non-processing). A producer error surfaces the same way -- nothing on this connection
    # reached the peer -- the intended behavior for a rewindable body. reapStream RSTs +
    # frees the slot (#261).
    if isCancellation(e) or e of KeepAliveRaceError or e of UnprocessedError:
      mux.reapStream(sid)
      raise
    let err = mux.connDeathError(sid, "navi: http/2 connection closed",
                                 attemptedWrite = true)
    mux.reapStream(sid)
    raise err
  return sid

proc awaitRespHeaders*(mux: H2Mux, sid: uint32) {.async.} =
  ## Wait until the response HEADERS of a stream opened with `openRequest` are in,
  ## leaving the stream open with its body queuing into `recvq` for a later
  ## `readChunk`/`drainDownload`. Raises on reset/goaway before headers, like `request`,
  ## having dropped the stream.
  # Wait for the response headers. As in drainDownload, there is no yield between the
  # state checks and registering `recvReady`, so the reader (which runs only while we
  # await) cannot slip a wake in between: no lost wakeup.
  while true:
    if sid notin mux.sinkStreams:            # abandoned under us (an aborted open)
      raise newException(IOError, "navi: http/2 stream closed")
    if not mux.alive and not mux.deliberateClose and mux.h2.streamEnded(sid) and
       not mux.h2.streamReset(sid):
      break     # the whole response arrived before the peer closed: `readChunk` drains it
    if not mux.alive:
      # The connection died while we waited for headers. Classify BEFORE `detachSink`,
      # which calls `takeResponse` and drops the stream -- that would clear `responseBegan`
      # / the reset flags and misread a 1xx-then-drop as a race (the same "classify before
      # detachSink clears flags" the reset path below relies on). `connDeathError` is the
      # sink/gated twin of `failAll`'s per-waiter classification.
      let err = mux.connDeathError(sid, "navi: http/2 connection closed")
      mux.detachSink(sid)
      raise err
    if mux.h2.streamReset(sid):
      let err = mux.resetError(sid)          # classify before detachSink clears flags
      mux.detachSink(sid)
      raise err
    if mux.h2.headersReady(sid): break
    if mux.h2.streamEnded(sid): break        # headers-only response (no body)
    if mux.h2.goneAway and mux.h2.streamUnprocessed(sid):
      # Above last-stream-id: not processed, retryable. At or below it, fall through
      # and keep waiting for headers -- the peer may still deliver them, and a real
      # close raises "connection closed" via the `not mux.alive` check above.
      mux.detachSink(sid)
      raise newException(UnprocessedError, "navi: http/2 request not processed")
    let ready = newFuture[void]("h2mux.recvhdr")
    mux.recvReady[sid] = ready
    try:
      await ready
    except CatchableError:                   # cancelled (a timeout or a token): free the
      if sid in mux.sinkStreams:             # stream and its slot, or they leak
        mux.reapStream(sid)
      raise
    mux.recvReady.del(sid)

proc sendAndReadHeaders*(mux: H2Mux, headers: seq[(string, string)], body: string,
                         bodyStream: BodyProducer = nil,
                         trailers: seq[(string, string)] = @[],
                         connectTunnel = false,
                         asyncStream: be.AsyncBodyProducer = nil,
                         cap = -1): Future[uint32] {.async.} =
  ## `openRequest`, then `awaitRespHeaders`: send the whole request and return the
  ## stream id once the response HEADERS arrive. The header/body split lets a pull-based
  ## caller inspect status/headers before deciding to drain. `connectTunnel` leaves the
  ## send side open (see `openRequest`'s `headOnly`). Used for WebSocket-over-h2.
  let sid = await mux.openRequest(headers, body, bodyStream, trailers, connectTunnel,
                                  asyncStream, cap)
  await mux.awaitRespHeaders(sid)
  return sid

proc openConnect*(mux: H2Mux, headers: seq[(string, string)]): Future[uint32] {.async.} =
  ## Open an Extended CONNECT (RFC 8441) tunnel stream and return its id once the
  ## response headers arrive (send side left open). The caller checks
  ## that `respSnapshot(sid).status` is 2xx, then uses `tunnelSend` / `tunnelRecv`.
  ## Waits for the peer's SETTINGS and requires ENABLE_CONNECT_PROTOCOL first
  ## (RFC 8441), so an origin that does not support it fails fast and clearly.
  await mux.settingsSeen
  if not mux.alive:
    raise newException(IOError, "navi: http/2 connection closed")
  if not mux.h2.peerAllowsConnect:
    raise newException(ProtocolError,
      "navi: server does not support WebSocket over HTTP/2 " &
      "(no SETTINGS_ENABLE_CONNECT_PROTOCOL); use an h1 WebSocket")
  return await mux.sendAndReadHeaders(headers, "", connectTunnel = true)

proc tunnelSend*(mux: H2Mux, sid: uint32, data: string) {.async.} =
  ## Send `data` as DATA frames on a tunnel stream (never END_STREAM), waiting on
  ## the flow-control window like `streamBody` so buffered memory stays bounded.
  if not mux.alive: raise newException(IOError, "navi: http/2 connection closed")
  await mux.send(mux.h2.queueSend(sid, data))
  while mux.alive and not mux.h2.sendDrained(sid) and not mux.h2.streamDone(sid):
    await mux.waitSendable(sid)

proc tunnelRecv*(mux: H2Mux, sid: uint32): Future[string] =
  ## One inbound tunnel chunk, or "" once the peer half-closes (drops the stream).
  mux.readChunk(sid)

proc tunnelClose*(mux: H2Mux, sid: uint32) {.async.} =
  ## Half-close the send side (END_STREAM) if still open, best-effort. The caller
  ## then closes the whole mux (a WebSocket owns a dedicated h2 connection).
  if mux.alive and sid in mux.sinkStreams and not mux.h2.streamDone(sid):
    try: await mux.send(mux.h2.finishSend(sid))
    except CatchableError: discard

proc dropStream*(mux: H2Mux, sid: uint32) =
  ## Non-awaiting cleanup of an abandoned (never-drained) sink stream, for a
  ## destructor: free its slot and buffers so it cannot leak. A best-effort
  ## RST_STREAM is fired and forgotten (the event loop flushes it later); it may not
  ## be sent if the connection is already gone.
  if sid notin mux.sinkStreams: return
  let onWire = sid in mux.wireStreams
  mux.sinkStreams.excl sid
  mux.trailerCapture.excl sid
  mux.sentStreams.excl sid
  mux.wireStreams.excl sid
  mux.recvq.del(sid)
  mux.wakeRecver(sid)                          # wake a parked readChunk racing us
  mux.clearSendReady(sid)                     # a tunnel may have a parked send
  mux.decoders.del(sid)
  mux.releaseSlot()
  if mux.alive:
    let rst = mux.rstOrDrop(sid, onWire)     # also drops the stream in the conn
    if rst.len > 0:
      mux.fireSend(rst)
  else:
    discard mux.h2.takeResponse(sid)

proc abandon*(mux: H2Mux, sid: uint32): Future[void] {.async.} =
  ## Await-capable abandon (from `close`): RST the stream and flush it, then free its
  ## slot and buffers.
  if sid notin mux.sinkStreams: return
  let onWire = sid in mux.wireStreams
  mux.sinkStreams.excl sid
  mux.trailerCapture.excl sid
  mux.sentStreams.excl sid
  mux.wireStreams.excl sid
  mux.recvq.del(sid)
  mux.wakeRecver(sid)                          # wake a parked readChunk racing us
  mux.clearSendReady(sid)                     # a tunnel may have a parked send
  mux.decoders.del(sid)
  mux.releaseSlot()
  if mux.alive:
    let rst = mux.rstOrDrop(sid, onWire)
    if rst.len > 0:
      try: await mux.send(rst)
      except CatchableError: discard
  else:
    discard mux.h2.takeResponse(sid)

proc request*(mux: H2Mux, headers: seq[(string, string)], body: string,
              bodyStream: BodyProducer = nil,
              trailers: seq[(string, string)] = @[],
              asyncStream: be.AsyncBodyProducer = nil,
              cap = -1): Future[H2Response] {.async.} =
  ## Open a stream, send the request, and await this stream's response. Blocks while
  ## the connection is at the peer's MAX_CONCURRENT_STREAMS, resuming when a stream
  ## completes (so a burst of concurrent requests is queued, not RST). When
  ## `bodyStream` is set the body is streamed chunk by chunk instead of `body`;
  ## `asyncStream` (awaited per chunk) outranks both when set.
  ##
  ## `cap` is the REQUESTING client's `maxResponseBytes` for this stream alone (#466);
  ## see `sendAndReadHeaders`.
  if not mux.alive:                        # the mux died between the router's canReuse
    raise newException(UnprocessedError,   # check and here (TOCTOU): the request was NEVER
      "navi: http/2 request not processed") # sent on this connection -> provably unprocessed
  while mux.alive and mux.activeStreams >= mux.h2.maxConcurrentStreams:
    let slot = newFuture[void]("h2mux.slot")
    mux.pendingSlots.addLast(slot)
    await slot
  if not mux.alive:                        # closed while parked on a concurrency slot:
    raise newException(UnprocessedError,   # still never sent, still provably unprocessed
      "navi: http/2 request not processed")
  if mux.h2.goneAway:       # a GOAWAY landed while we waited: opening a new stream now
    raise newException(UnprocessedError,   # would break RFC 9113 6.8 (peer PROTOCOL_ERRORs
      "navi: http/2 request not processed") # and drops the conn). Retry on a fresh conn.
  if mux.h2.nextStreamExhausted:   # 2^31 stream ids used (RFC 9113 5.1.1): opening one
    raise newException(UnprocessedError,   # more would alias an old id. Retry on a fresh
      "navi: http/2 request not processed") # connection; canReuse already retires this one.
  # Streaming responses go through sendAndReadHeaders + readChunk/drainDownload on
  # the handle, not here, so this path is buffered: it waits for the whole response.
  # (`bodyStream` still streams the request body up.)
  let sid = mux.h2.openStream()
  if cap >= 0: mux.h2.setStreamMaxBody(sid, cap)   # this requester's cap, not the conn's
  let fut = newFuture[H2Response]("h2mux.stream")
  mux.waiters[sid] = fut
  try:
    if asyncStream != nil:
      await mux.send(mux.h2.encodeRequestHead(sid, headers), sid)
      await mux.streamBodyAsync(sid, asyncStream, trailers)
    elif bodyStream != nil:
      await mux.send(mux.h2.encodeRequestHead(sid, headers), sid)
      await mux.streamBody(sid, bodyStream, trailers)
    else:
      await mux.send(mux.h2.encodeRequest(sid, headers, body, trailers), sid)
    mux.sentStreams.incl sid              # request fully on the wire (see connDeathError)
  except CatchableError as e:
    # The send raised at WRITE time (transport error), or the user's BodyProducer raised.
    # A genuine cancellation (chronos guard timeout / CancelToken) is NOT a keep-alive
    # race: reap and re-raise it untouched. Otherwise the waiter is registered but no
    # END_STREAM/RST is on the wire and the slot is held; left alone the mux stays pooled
    # and repeated producer failures exhaust MAX_CONCURRENT_STREAMS. Two orderings can
    # reach here (issue #261 + the keep-alive race): the send raised first (failAll has not
    # run), or a concurrent reader close ran `failAll` first and already CLASSIFIED + failed
    # `fut`. In the latter case consume `fut`'s classified error (so asyncdispatch does not
    # warn about an unread failed future) and prefer it; otherwise classify the raw
    # transport error ourselves (`attemptedWrite`: a partial write is the ambiguous race,
    # not proof of non-processing) so the retry layer sees a KeepAliveRaceError/
    # UnprocessedError it can act on rather than a raw OSError it declines. reapStream RSTs
    # + frees the slot.
    if isCancellation(e):
      mux.reapStream(sid)
      raise
    var chosen: ref CatchableError =
      if e of KeepAliveRaceError or e of UnprocessedError: e
      else: mux.connDeathError(sid, "navi: http/2 connection closed",
                               attemptedWrite = true)
    if fut.finished and fut.failed:
      let prior = fut.readError()          # consume failAll's already-classified failure
                                           # (else asyncdispatch warns on the unread future)
      if prior of KeepAliveRaceError or prior of UnprocessedError:
        chosen = (ref CatchableError)(prior)   # prefer the reader's classification
    mux.reapStream(sid)
    raise chosen
  result = await fut
