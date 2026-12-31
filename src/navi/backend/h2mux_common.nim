## Shared HTTP/2 multiplexer body, `include`d by both `h2mux.nim` (asyncdispatch)
## and `h2mux_chronos.nim` (chronos). The includer imports its own async runtime and its
## backend `Conn` (aliased `be`) first, so `Future`, `newFuture`, `await`, `{.async.}` and
## the transport ops resolve per backend, and defines before this fragment what the two runtimes do
## not have in common: `yieldTurn`, `detach`, `settles`, `outlasting`, `firstOf`, `lands`,
## `dropRead`, `hangUp`, `onPulled` and `dropPull`.
##
## Not a standalone module: it references symbols the includer imports, so do not
## `nim check` it directly.
##
## One transport carries many concurrent streams. Three parties work on it:
##
## * The READER is the only one that reads. It feeds what it gets into the sans-io
##   `H2Conn` and tells each `H2Stream` what came of it. It never frames request DATA.
## * The PUMP is the only one that frames requests and the only one that writes. It takes
##   what there is to send at that moment (control frames, new requests, staged DATA that
##   the windows allow), writes it, and looks again. So bytes go out in the order in which
##   they were framed, and nothing is framed that is not then written. It runs while there
##   is something to send, as a task of its own: nobody who waits for it can be cancelled
##   with half a frame out.
## * Everyone else (requests, uploads, tunnels, body readers) changes the state, wakes the
##   pump (`kick`) and waits on their own `H2Stream`.
##
## What became of a request is a property of its `H2Stream`: `id` says whether anything of
## it can have reached the peer, and `over`, `resp` and `error` are its outcome, which
## `settle` decides once.
##
## Turn budget (issue #461). An `await` on a future that is already finished does
## not return to the event loop on either runtime, so a loop whose steps keep
## completing at once never yields. The mux has two such loops on a fast download:
## the reader, whose `recvSome` keeps completing in place on a TLS socket that
## always has bytes, and the body puller (`readChunk`, behind `each`, `drain`, a sink
## and the WebSocket tunnel), which hands out bytes the reader already queued
## without touching the socket. What that costs is loop TURNS, not time: an
## h2 upload moves one peer window (64 KiB under hypercorn) per event-loop turn in
## which its own reader gets to parse a WINDOW_UPDATE, so next to a download the
## transport's time slice (2000 us, `fairness`, #462) alone leaves an upload with
## about 500 turns a second however fast the download runs, which caps such an
## upload near 500 x 64 KiB = 32 MB/s (measured: 640 MB in 20 s on the mixed h2
## cell). So both loops give the loop a turn (`yieldTurn`, defined per backend) once
## they have moved `muxTurnBudget` bytes without parking: the turn rate then scales
## with the download instead of the clock. A loop that parks for real resets its
## count, so a transfer the network paces never pays for the extra turn. The pump has no
## budget of its own: it runs the transport's slice check before each write.

type
  H2Stream* = ref object
    ## One request, or tunnel, on a connection.
    id: uint32               ## 0 until the pump frames the header block and hands it to
                             ## the transport. While it is 0 the peer cannot have seen
                             ## anything of the request, which may be sent again elsewhere;
                             ## from then on it may have been processed.
    over: bool               ## the outcome is known: `resp`, or `error` if there is one.
                             ## Nothing changes it any more.
    error: ref CatchableError
    resp: H2Response         ## the body only if `not sink`
    head, trailers: seq[(string, string)]  ## the request, until the pump takes it
    body: string
    tunnel: bool             ## what arrived is handed out whoever reset the stream
    streamed: bool           ## the body is staged piece by piece once the stream is open
    sink: bool               ## the response body is read with `readChunk`, which paces the
                             ## peer: the receive window opens as the chunks are taken
    headersIn: bool          ## `sink`, or `unwanted`: `resp` has the status and headers
    superseded: Superseded   ## asked once the headers are in, if there is one
    unwanted: bool           ## what it said: the headers are all of the response that
                             ## counts, so `error` does not either once they are in
    chunks: Deque[string]    ## `sink` only: body that `readChunk` has yet to take, one
                             ## entry per read off the socket, so that it is handed on in
                             ## the steps it came in
    cap: int                 ## max response body bytes, of the client that sent this
                             ## request (`maxResponseBytes` is live configuration, and
                             ## clients configured differently share a connection, #466);
                             ## -1 for the connection's default
    decompress: bool         ## decode content-encoding in `readChunk`; as for `cap`
    decoder: CappedDecoder   ## `sink` only, from the first chunk on (`decoding`)
    decoding: bool
    unacked: int             ## `sink` only: bytes in the decoder, which are given back to
                             ## the peer's window once all they decode to was taken
    begun: MonoTime          ## when the request was put in line
    changed: Future[void]    ## whoever waits for the response is parked here
    since: MonoTime          ## ... since then
    pulled: Future[void]     ## and here the upload that waits for its producer
    framed: int              ## `over` only: what `H2Conn.bodySent` had come to by then
  Superseded* = proc(head: H2Response): bool {.closure, gcsafe, raises: [].}
    ## Whether nobody will want the body of the response with these headers.
  LateTrailers* = proc(): seq[(string, string)] {.closure, gcsafe,
                                                 raises: [CatchableError].}
    ## The request trailers, asked for once the body producer has ended.
  SendWait = object
    ## Someone who waits for request DATA to be written (see `written`).
    stream: H2Stream
    goal: int                ## in terms of `H2Conn.bodySent`, or `wholeRequest`
    since: MonoTime
    done: Future[bool]       ## false if the stream ended first
  H2Mux* = ref object
    transport: be.Conn
    h2: H2Conn
    waiting: Deque[H2Stream]           ## requests that the pump has yet to open, in order
    givenUp: int                       ## how many of those are `over`
    streams: Table[uint32, H2Stream]   ## the open ones, none of which is `over`
    control: string          ## control frames that the pump has yet to write
    pumping: bool            ## the pump runs, or has failed and will not run again
    sends: seq[SendWait]
    wrote: Future[void]      ## the reader, waiting for the pump to get on
    decompress: bool         ## default for `H2Stream.decompress`
    cap: int                 ## default for `H2Stream.cap`: `maxResponseBytes` of whoever
                             ## opened the connection
    alive: bool
    deliberateClose: bool    ## `close` ended the connection, not the peer
    clientClosed: bool       ## ... and the client is closed as well, which makes it a
                             ## `ClientClosedError`
    retired: bool            ## replaced by another connection: closes when its last
                             ## stream ends (see `retire`)
    writeFailed: bool        ## a write failed: the reader is about to notice the end
    stalled: string          ## a write's TimeoutError message, once the peer stopped
                             ## taking data
    teardown: Future[void]   ## the transport being closed, by whoever came first: its
                             ## unshared SSL_CTX must not be freed twice (issue #314)
    readerDone: Future[void] ## completed once the reader has exited and the
                             ## transport is closed, so `close` can join it
    settingsSeen: Future[void]  ## completed once the peer's initial SETTINGS is seen
                                ## (or the reader exits), so an Extended CONNECT can gate
                                ## on ENABLE_CONNECT_PROTOCOL before sending (RFC 8441)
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
    idleSince: MonoTime         ## since when nobody has used it (see `idleMs`)
    inVain: MonoTime            ## if not 0: since when the peer has not answered somebody
                                ## who has given up since (see `arrives`)
    drainSpent: int             ## body bytes `readChunk` has handed out (across every
                                ## stream on this mux) since a body puller last parked
                                ## or yielded; see the turn budget above (#461)
    readTimedOut: bool          ## `readerError` is that of `timeouts.read`
    pingLost: bool              ## ... or of a peer that answered no PING
    readerError: string         ## why the reader stopped, unless the peer just closed:
                                ## a transport read error, a runtime fault. Appended to
                                ## the connection-closed failure, so that the two can be
                                ## told apart in a soak.

const goAwayGraceMs = 30_000
  ## After a GOAWAY the peer promises (via last-stream-id) to finish the covered
  ## streams, so the reader keeps waiting for their responses. Bound that wait with
  ## a generous idle grace (reset on each datagram), so a peer that sends GOAWAY and
  ## then neither delivers nor closes cannot hang in-flight requests forever.

const lastWordsMs = 1000
  ## How long a failing connection has to hand over what it still carries: the peer's
  ## answers once a write has failed, our GOAWAY once the peer has broken the protocol.

const h2KeepAlivePayload = "navi-kpa"   # 8 opaque PING bytes; any inbound frame answers

const muxTurnBudget = beapi.naviReadBufSize
  ## Bytes the mux reader, or the body pullers together, may move without parking
  ## before yielding the event loop a turn (issue #461; see the module doc). One
  ## socket read buffer, so each loop yields about once per read's worth. Larger
  ## budgets measured proportionally worse for the other work on the loop (the mixed
  ## soak's upload, requests, ws and sse slices).

const writeBatch = 256 * 1024
  ## About how much the pump frames at a time. What is framed can neither be taken back
  ## nor be overtaken, so this bounds how long a PING or another stream waits behind a
  ## large upload, and the memory such an upload takes twice.

const maxControl = 64 * 1024
  ## The reader stops reading while more control frames than this are unwritten, or a peer
  ## that sends PINGs and reads nothing could have us store the answers without bound.

template finish(fut, value: untyped) =
  ## Complete a future that whoever waits for it may have cancelled.
  if not fut.isNil and not fut.finished:
    try: fut.complete(value)
    except Exception: discard

template finish(fut: untyped) =
  if not fut.isNil and not fut.finished:
    try: fut.complete()
    except Exception: discard

# --- the state of a request ---------------------------------------------

proc activeStreams(mux: H2Mux): int =
  ## Requests that somebody waits for, open or still in line.
  mux.streams.len + mux.waiting.len - mux.givenUp

proc hangUpIfIdle(mux: H2Mux) =
  ## A connection that takes no more requests closes with its last stream.
  if mux.alive and (mux.retired or mux.h2.goneAway) and mux.activeStreams == 0:
    be.shutdownConn(mux.transport)       # the reader sees EOF and closes it
    mux.control.setLen(0)                # or the pump would write it to a dead connection

proc wake(st: H2Stream) =
  let waiter = move st.changed
  finish waiter

proc parked(st: H2Stream): Future[void] =
  ## Until `wake`. There is no yield between a caller's checks and this, so the reader,
  ## which runs only while they wait, cannot get in between.
  result = newFuture[void]("h2mux.stream")
  st.changed = result
  st.since = getMonoTime()

const wholeRequest = high(int)
  ## The goal of someone who waits for the end of the request.

proc framed(mux: H2Mux, st: H2Stream, goal: int): bool {.inline.} =
  st.id != 0 and max(st.framed, mux.h2.bodySent(st.id)) >= goal

proc noteFramed(mux: H2Mux, st: H2Stream) =
  ## Before the stream is dropped, which forgets it.
  st.framed = max(st.framed, mux.h2.bodySent(st.id))

proc settle(mux: H2Mux, st: H2Stream, error: ref CatchableError = nil,
            discardBody = false) =
  ## The outcome of `st`: the response in `st.resp`, or `error`. With `discardBody` the
  ## chunks that `readChunk` has not taken yet are not wanted either.
  if discardBody:
    st.chunks.clear()
    st.decoder = CappedDecoder()
  if st.over: return
  st.over = true
  st.error = error
  mux.noteFramed(st)
  if st.id != 0: mux.streams.del st.id
  else:                                   # still in line
    st.head.setLen(0)
    st.body = ""
    inc mux.givenUp
    if mux.givenUp * 2 > mux.waiting.len:
      var left = initDeque[H2Stream]()
      for w in mux.waiting:
        if not w.over: left.addLast w
      mux.waiting = left
      mux.givenUp = 0
  st.wake()
  finish st.pulled
  mux.sends.keepItIf:
    # What had been framed is written or about to be, and only the pump can tell. If the
    # end of the stream decided, a send would fail or not by which of the two was first.
    let stays = it.stream != st or (mux.framed(st, it.goal) and not mux.writeFailed)
    if not stays: finish(it.done, false)
    stays
  # (Later if somebody has been handed the connection since `st` started.)
  if mux.activeStreams == 0: mux.idleSince = max(mux.idleSince, getMonoTime())
  mux.hangUpIfIdle()

# --- the pump -----------------------------------------------------------

proc waitedMs(since: MonoTime): int = int((getMonoTime() - since).inMilliseconds)

proc timedOut(mux: H2Mux, st: H2Stream): bool =
  ## Whether `st` waited for `timeouts.read` in vain. It may also have come a moment before
  ## others had, and then the connection is just gone.
  mux.readTimedOut and (mux.h2.responseBegan(st.id) or
                        st.begun.waitedMs >= mux.transport.readMs)

proc notSent(mux: H2Mux, st: H2Stream = nil): ref CatchableError {.gcsafe, raises: [].} =
  ## A request that cannot start on this connection. Nothing of it was sent, so it may be
  ## replayed on another, unless the client is closed. One that stood in line until the read
  ## limit was up has timed out all the same.
  if mux.clientClosed: closedError()
  elif st != nil and mux.timedOut(st):
    newException(response.TimeoutError, mux.readerError)
  else:
    newException(UnprocessedError, "navi: http/2 request not processed: " &
      "the connection was closing before it could be sent")

proc takesRequests(mux: H2Mux): bool =
  ## Whether a new stream may still be opened: not after a GOAWAY (RFC 9113 6.8), nor
  ## once all 2^31 ids are used (5.1.1).
  mux.alive and not mux.writeFailed and mux.h2.canReuse

proc refuseWaiting(mux: H2Mux) =
  let refused = move mux.waiting
  mux.waiting = initDeque[H2Stream]()
  mux.givenUp = 0
  for st in refused: mux.settle(st, mux.notSent(st))

proc open(mux: H2Mux, st: H2Stream, outbuf: var string) =
  ## Frame the start of `st`. From here on it counts as sent.
  let h2 = mux.h2
  st.id = h2.openStream()
  mux.streams[st.id] = st
  if st.cap >= 0: h2.setStreamMaxBody(st.id, st.cap)
  if st.sink: h2.setSinkMode(st.id)
  let bare = not st.streamed and st.body.len == 0 and st.trailers.len == 0
  outbuf.add h2.encodeRequestHead(st.id, st.head, endStream = bare)
  if not bare and not st.streamed:
    h2.stage(st.id, move st.body)
    h2.stageEnd(st.id, st.trailers)
  st.head.reset()
  st.body.reset()
  st.trailers.reset()

proc canOpen(mux: H2Mux): bool =
  mux.waiting.len > mux.givenUp and mux.streams.len < mux.h2.maxConcurrentStreams

proc nextWrite(mux: H2Mux): string =
  ## What to write now, whole frames; "" if there is nothing. Only the pump calls this,
  ## right before it writes the result.
  result = move mux.control
  if not mux.alive: return               # a GOAWAY may still go out, but no requests
  while mux.canOpen and result.len < writeBatch:
    if not mux.takesRequests:
      mux.refuseWaiting()
      break
    let st = mux.waiting.popFirst()
    if st.over: dec mux.givenUp
    else: mux.open(st, result)
  if result.len < writeBatch: mux.h2.release(result, writeBatch - result.len)

proc pump(mux: H2Mux) {.async.} =
  try:
    while true:
      await be.fairYield()
      mux.sends.keepItIf:                      # all that is framed by now is written, too
        let written = mux.framed(it.stream, it.goal)
        if written: finish(it.done, true)
        not written
      let data = mux.nextWrite()
      if data.len == 0: break
      await be.sendAll(mux.transport, data, fair = false)
      finish mux.wrote
    mux.pumping = false
  except CatchableError as e:
    # Whether a request was answered all the same is for the reader to tell: the peer may
    # have sent its response before it hung up. `pumping` stays set, so nothing follows.
    mux.writeFailed = true
    if e of response.TimeoutError:
      mux.stalled = e.msg                # `sendAll` has shut the connection down
    finish mux.wrote
    mux.refuseWaiting()
    mux.sends.keepItIf:                    # (a stream that is not over sees to its own)
      if it.stream.over: finish(it.done, false)
      not it.stream.over
    if not await settles(mux.readerDone, lastWordsMs):
      be.shutdownConn(mux.transport)

proc kick(mux: H2Mux) {.gcsafe, raises: [].} =
  ## Have the pump send what there is to send.
  if mux.pumping: return
  if mux.control.len == 0 and
     not (mux.alive and (mux.canOpen or mux.h2.sendable)): return
  mux.pumping = true
  detach mux.pump()

proc waitedInVain(mux: H2Mux, since: MonoTime) =
  if mux.inVain == MonoTime() or since < mux.inVain: mux.inVain = since

proc written(mux: H2Mux, st: H2Stream, goal: int): Future[bool] {.async.} =
  ## Wait until the first `goal` bytes of the request body (0: its header block) are
  ## written. False if the stream ended before they were framed, or the write failed.
  mux.kick()
  if st.over and (mux.writeFailed or not mux.framed(st, goal)): return false
  if not mux.pumping and mux.framed(st, goal): return true
  let done = newFuture[bool]("h2mux.written")
  let since = getMonoTime()
  mux.sends.add SendWait(stream: st, goal: goal, since: since, done: done)
  try: return await done
  except CatchableError as e:            # cancelled
    mux.waitedInVain(since)
    mux.sends.keepItIf(it.done != done)
    raise e

# --- the end of a request -----------------------------------------------

proc unprocessed(mux: H2Mux, st: H2Stream): ref CatchableError {.gcsafe, raises: [].} =
  newException(UnprocessedError, "navi: http/2 request not processed: " &
    (if mux.h2.streamReset(st.id): "the server refused the stream"
     else: "the server is closing the connection"))

proc resetError(mux: H2Mux, st: H2Stream): ref CatchableError {.gcsafe, raises: [].} =
  ## The exception a RST_STREAM maps to. Read before `takeResponse` clears the flags.
  if mux.h2.streamTooLarge(st.id):
    newException(ResponseTooLargeError, "navi: response exceeded maxResponseBytes")
  elif mux.h2.streamFieldsTooLarge(st.id):
    newException(HeaderTooLargeError, h2FieldsTooLargeErr)
  elif mux.h2.streamUnprocessed(st.id): mux.unprocessed(st)
  else: newException(IOError, "navi: http/2 stream reset")

proc connDeathError(mux: H2Mux, st: H2Stream): ref CatchableError {.gcsafe, raises: [].} =
  ## What the end of the connection means for `st`. The first of these that applies:
  ##   * `close` was called: a plain `IOError`, or `ClientClosedError`. The client tore
  ##     the connection down, nothing is retryable.
  ##   * nothing of the request was sent: `UnprocessedError`, retryable for any method,
  ##     unless it waited in line for `timeouts.read` (below).
  ##   * the peer broke the protocol (`connError`): an `IOError` that says how.
  ##   * the peer said that it did not process it: `UnprocessedError`.
  ##   * the peer STOPPED TAKING DATA (`stalled`): a `TimeoutError`, as on h1. Which
  ##     stream's bytes were stuck does not matter, one connection carries them all.
  ##   * it was SILENT for `timeouts.read`: a `TimeoutError` as well, and as on h1 only
  ##     `retry.limit` allows another attempt. A slow server is not a closed connection.
  ##   * a response BEGAN, if only with a 1xx: a plain `IOError`. The peer demonstrably
  ##     started responding, so a replay could double-apply.
  ##   * else the ambiguous keep-alive race: something was sent, no response began.
  ##     `KeepAliveRaceError`, which the retry layer may replay (idempotent, or any method
  ##     with an Idempotency-Key).
  const msg = "navi: http/2 connection closed"
  if mux.deliberateClose:
    if mux.clientClosed: return closedError()
    return newException(IOError, "navi: connection closed")
  if st.id == 0: return mux.notSent(st)
  if mux.h2.connError.len > 0:
    return newException(IOError, "navi: http/2 " & mux.h2.connError)
  if mux.h2.streamUnprocessed(st.id): return mux.unprocessed(st)
  if mux.stalled.len > 0: return newException(response.TimeoutError, mux.stalled)
  if mux.timedOut(st): return newException(response.TimeoutError, mux.readerError)
  let why = if mux.readerError.len > 0: msg & " (reader: " & mux.readerError & ")" else: msg
  if mux.h2.responseBegan(st.id): newException(IOError, why)
  else: newException(KeepAliveRaceError, why)

proc giveUp(mux: H2Mux, st: H2Stream, error: ref CatchableError) {.gcsafe, raises: [].} =
  ## Nobody wants `st` any more. The peer is told, if it can have heard of it: a RST_STREAM
  ## for a stream that was never opened is a connection error (RFC 9113 6.4), which takes
  ## every other stream down.
  try:
    if not st.over:
      if st.changed != nil: mux.waitedInVain(st.since)
      for w in mux.sends:
        if w.stream == st: mux.waitedInVain(w.since)
    if not st.over and st.id != 0 and mux.alive:
      mux.noteFramed(st)
      mux.control.add mux.h2.resetStream(st.id)
    # A body that is not read to its end has not ended well, even if all of it had come.
    if st.over and st.sink and st.error.isNil: st.error = error
    mux.settle(st, error, discardBody = true)
    mux.kick()
  except Exception: discard                # completing a future can raise on asyncdispatch

proc dropStream*(mux: H2Mux, st: H2Stream) {.gcsafe, raises: [].} =
  ## Stop reading `st`: free its slot and what it has buffered, and tell the peer.
  mux.giveUp(st, newException(IOError, "navi: http/2 stream closed"))

proc failAll(mux: H2Mux) =
  ## The connection is over, and so is everything on it. What `readChunk` has not taken
  ## yet is still handed out before the error, unless the client itself hung up: a peer
  ## that sends a WebSocket Close or most of a response and then closes was heard.
  mux.alive = false
  var ended: seq[H2Stream]
  for st in mux.streams.values: ended.add st
  for st in ended: mux.settle(st, mux.connDeathError(st), discardBody = mux.deliberateClose)
  mux.refuseWaiting()
  finish mux.wrote

# --- the reader ---------------------------------------------------------

proc advance(mux: H2Mux, st: H2Stream) =
  ## The peer has sent something on `st`. If the last of it was a reset, what came before
  ## is still handed out, and then the error. Not if the reset is navi's own, unless `st`
  ## is a tunnel: the messages that came before the peer's mistake are whole.
  let h2 = mux.h2
  if st.superseded != nil and not st.headersIn and h2.headersReady(st.id):
    if st.superseded(h2.peekResponse(st.id)):
      st.unwanted = true
      st.headersIn = true
      st.resp = h2.respSnapshot(st.id)
      st.wake()
      if not mux.framed(st, wholeRequest):     # nor the rest of the request
        mux.giveUp(st, nil)
        return
    st.superseded = nil
  if h2.streamReset(st.id) and not (st.tunnel or h2.streamResetByPeer(st.id)):
    let error = mux.resetError(st)
    mux.noteFramed(st)
    discard h2.takeResponse(st.id)
    mux.settle(st, error, discardBody = true)
    return
  var news = false
  if st.sink:
    if not st.headersIn and h2.headersReady(st.id):
      st.headersIn = true
      st.resp = h2.respSnapshot(st.id)
      news = true
    let raw = h2.takeBody(st.id)
    if raw.len > 0:
      st.chunks.addLast raw
      news = true
  if h2.streamEnded(st.id):
    let reset = if h2.streamReset(st.id): mux.resetError(st) else: nil
    let short = h2.streamLengthMismatch(st.id)   # body != declared Content-Length
    mux.noteFramed(st)
    st.resp = h2.takeResponse(st.id)
    # (An `if` expression would be a nil `ref IOError` converted to its parent type, which
    # is undefined behaviour in the C that Nim makes of it.)
    var error: ref CatchableError
    if reset != nil: error = reset
    elif short: error = newException(IOError, bodyLengthErr)
    mux.settle(st, error)
  elif news: st.wake()

proc received(mux: H2Mux, chunk: string) =
  mux.sawFrameSinceTick = true             # inbound bytes: liveness for the keepalive
  mux.inVain = MonoTime()
  let answers = mux.h2.receive(chunk)
  if not mux.writeFailed: mux.control.add answers
  if mux.h2.sawPeerSettings: finish mux.settingsSeen   # for a waiting Extended CONNECT
  for id in mux.h2.touchedStreams:
    let st = mux.streams.getOrDefault(id)
    if st != nil: mux.advance(st)
  if mux.h2.goneAway:
    # Streams above the last id will not be processed, or no further if an answer had
    # begun. The others may still finish.
    mux.refuseWaiting()
    var refused: seq[H2Stream]
    for st in mux.streams.values:
      if mux.h2.streamDisowned(st.id): refused.add st
    for st in refused:
      let error = if mux.h2.streamUnprocessed(st.id): mux.unprocessed(st)
                  else: newException(IOError, "navi: http/2 server gave up the request")
      mux.noteFramed(st)
      discard mux.h2.takeResponse(st.id)
      mux.settle(st, error)
  mux.kick()                               # answers, room in a window, a free slot

proc controlWritten(mux: H2Mux, limit: int) {.async.} =
  ## Wait until no more than `limit` bytes of control frames are unwritten, or the
  ## connection has failed.
  while mux.control.len > limit and not mux.writeFailed:
    mux.wrote = newFuture[void]("h2mux.wrote")
    await mux.wrote

proc closeTransport(mux: H2Mux): Future[void] =
  if mux.teardown.isNil: mux.teardown = be.close(mux.transport)
  mux.teardown

proc close*(mux: H2Mux, clientClosed = false) {.async.} =
  ## Shut the connection down: fail what is on it, wake the reader, and wait for it to
  ## close the transport and exit. All of that happens too if this is cancelled, only
  ## nobody waits for it.
  if not mux.readerDone.finished:
    mux.clientClosed = mux.clientClosed or clientClosed
    mux.deliberateClose = true           # a plain IOError, not a retryable race
    mux.failAll()
    mux.hangUp()
    # `failAll` clears `alive` with no await before this one, and that ordering is
    # load-bearing: on asyncdispatch the `or` in `keepAlive` would clear the continuation
    # that this appends (issue #468).
    await outlasting(mux.readerDone)

proc anyoneFor(mux: H2Mux, ms: int): int =
  ## For how much of `ms` nobody has yet waited for the peer: 0 if somebody has all that
  ## time, for the response, more of it, or room to send.
  result = ms
  for st in mux.streams.values:
    if st.changed != nil: result = min(result, ms - st.since.waitedMs)
  for w in mux.sends: result = min(result, ms - w.since.waitedMs)
  for st in mux.waiting:
    if st.changed != nil: result = min(result, ms - st.since.waitedMs)
  result = max(result, 0)

proc arrives(mux: H2Mux, read: Future[string]): Future[bool] {.async.} =
  ## Wait for `read` within `timeouts.read`, which raises. That counts only while somebody
  ## waits for the peer: a request that comes after a long silence has all of it, and a
  ## WebSocket or a download that nobody reads just now does not end. A connection with no
  ## stream on it does. False if the grace after a GOAWAY is over.
  ##
  ## If each gives up before its time is up (`timeouts.total`, a cancel), none sees the
  ## limit through. The connection then takes no new requests, or a peer that has gone dark
  ## would get every one of them, for ever.
  let ms = mux.transport.readMs
  let inGrace = mux.h2.goneAway and mux.activeStreams > 0
  let graceEnds = deadlineAfter(goAwayGraceMs)
  if ms <= 0 and not inGrace: return true
  var limit = mux.transport.readLimit
  while true:
    var wait = if ms > 0: limit.waitMs else: goAwayGraceMs
    if inGrace: wait = min(wait, max(remainingMs(graceEnds), 1))
    if await lands(read, wait): return true
    if ms > 0 and mux.transport.readExpired(limit):
      let left = if mux.activeStreams == 0: 0 else: mux.anyoneFor(ms)
      if left == 0:
        await dropRead(mux.transport, read)
        raise newException(response.TimeoutError, readTimeoutMsg(ms))
      limit.renew(left)
      if mux.inVain != MonoTime() and mux.inVain.waitedMs >= ms: mux.retired = true
    if inGrace and remainingMs(graceEnds) <= 0:
      await dropRead(mux.transport, read)
      return false

proc reader(mux: H2Mux) {.async.} =
  var spent = 0      # bytes read without the read parking since the last turn (#461)
  try:
    while mux.alive:
      let read = be.recvKept(mux.transport)
      if not read.finished: spent = 0      # the read parks: the loop turns anyway
      if not read.finished and not await mux.arrives(read): break
      let chunk = await read
      if chunk.len == 0 or not mux.alive: break
      mux.received(chunk)
      if mux.h2.connError.len > 0:
        mux.failAll()
        discard await settles(mux.controlWritten(0), lastWordsMs)     # our GOAWAY
        break
      if mux.h2.goneAway and mux.activeStreams == 0: break
      if mux.control.len > maxControl: await mux.controlWritten(maxControl)
      spent += chunk.len
      if spent >= muxTurnBudget:
        # A read buffer's worth arrived without the read parking, so the loop has
        # not turned since. Yield one AFTER the streams have been told, so that whoever
        # they woke runs on this turn, and so does every other
        # connection's reader: an upload's WINDOW_UPDATE gets parsed once per read's
        # worth of download, not once per fairness slice (#461; see the module doc).
        spent = 0
        await yieldTurn()
        sliceRestart()                            # the loop just turned
  except CatchableError as e:
    if not mux.pingLost:
      # (Without the trace that asyncdispatch appends to the message of a debug build.)
      mux.readerError = e.msg
      let trace = mux.readerError.find("\nAsync traceback:")
      if trace >= 0: mux.readerError.setLen(trace)
      mux.readTimedOut = e of response.TimeoutError
  if mux.stalled.len == 0 and mux.transport.peerStalled:     # (the pump is yet to say so)
    mux.stalled = writeTimeoutMsg(mux.transport.readMs)
  mux.failAll()
  mux.control.setLen(0)
  try: await mux.closeTransport()
  except CatchableError: discard
  finish mux.settingsSeen                         # openConnect, on a dead connection
  finish mux.readerDone

proc keepAlive(mux: H2Mux) {.async.} =
  ## Once per interval (not per chunk): if a connection with active streams has gone a
  ## whole interval with no inbound frame, PING it; if the next interval is still
  ## silent, treat the connection as dead and tear it down so its streams fail over.
  ## Any inbound frame -- not only a PING ACK -- counts as liveness (the reader sets
  ## `sawFrameSinceTick`), so this tracks a live transport, not a responsive app. So does a
  ## peer that is taking an upload: the PING is queued behind that.
  var taken = mux.transport.takenBytes
  try:
    while mux.alive:
      let interval = mux.keepAliveMs   # read live: config may change it between ticks (#360)
      # Disabled (config set it to 0 on a reused mux): a later re-enable spawns a fresh
      # loop via `applyKeepAlive`, so this one can exit.
      if interval <= 0: break
      await firstOf(interval, mux.readerDone)
      if not mux.alive or mux.readerDone.finished: break
      let busy = mux.transport.peerBusy(taken)
      if mux.sawFrameSinceTick:
        mux.sawFrameSinceTick = false
        mux.pingOutstanding = false          # a frame arrived this interval: alive
      elif mux.activeStreams == 0 and mux.settingsSeen.finished:
        mux.pingOutstanding = false           # nothing to protect: idle without pinging
        # ... but a connection still waiting for the peer's SETTINGS IS being waited on
        # (openConnect parks on settingsSeen with zero active streams), so keep probing
        # while settingsSeen is unfinished: a peer that completes ALPN=h2 then goes dark
        # before its SETTINGS would otherwise never be torn down (issue #265).
      else:
        case mux.pingOutstanding.quietInterval(busy)
        of qsWait: continue                   # its answer is due only behind that upload
        of qsDead:                            # pinged last interval, still silent
          mux.alive = false
          mux.readerError = "navi: http/2 keepalive timed out"
          mux.pingLost = true
          be.shutdownConn(mux.transport)      # wake the reader; it fails streams + closes
          break
        of qsPing: discard
        # Not waited for: on a network partition with a request body in flight the pump
        # is stuck, and this loop has to go on ticking to notice (issue #264).
        mux.control.add encodePing(h2KeepAlivePayload)
        mux.kick()
  except CatchableError:
    discard   # a failed transport tears down via the reader; nothing to do here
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
    detach mux.keepAlive()

# --- the connection -----------------------------------------------------

proc newH2Mux*(transport: be.Conn, maxBody = 0, decompress = false,
               keepAliveMs = 0, streamWindow = 0,
               connWindow = 0): Future[H2Mux] {.async.} =
  ## Take ownership of a freshly connected h2 transport, send the preface, and
  ## start the background reader. For the windows see `initH2Conn`.
  let mux = H2Mux(transport: transport, alive: true,
                  h2: initH2Conn(maxBody, streamWindow, connWindow),
                  decompress: decompress, cap: maxBody,
                  readerDone: newFuture[void]("h2mux.readerDone"),
                  settingsSeen: newFuture[void]("h2mux.settingsSeen"))
  try:
    await be.sendAll(transport, mux.h2.preamble())
  except CatchableError:
    # The reader (which owns closing the transport) has not started yet, so if the
    # preface send fails nothing else closes the transport we just took ownership of.
    # Close it here before re-raising, or the fd/TLS handle leaks -- the caller's
    # `except` frees the pending-future, not this connection (issue #311).
    await be.close(transport)
    raise
  detach mux.reader()
  mux.applyKeepAlive(keepAliveMs)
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

proc canReuse*(mux: H2Mux): bool =
  mux.takesRequests and not mux.retired and be.isOpen(mux.transport)

proc closed*(mux: H2Mux): bool = mux.readerDone.finished
  ## Whether the connection is gone, and all it held released.

proc retire*(mux: H2Mux) =
  ## No new requests come here any more. Those that are under way may finish.
  mux.retired = true
  mux.hangUpIfIdle()

proc handOut*(mux: H2Mux) = mux.idleSince = deadlineAfter(handoutMs)
  ## Somebody is about to start a request on the connection.

proc idleMs*(mux: H2Mux): int =
  ## For how long nobody has used the connection: neither waited for anything on it nor
  ## been handed it (`handOut`, which has to come first).
  if mux.activeStreams == 0: int((getMonoTime() - mux.idleSince).inMilliseconds) else: 0

proc takenBytes*(mux: H2Mux): int = mux.transport.takenBytes
  ## What the peer has taken of everything sent on the connection.

proc peerBusy*(mux: H2Mux, last: var int): bool = mux.transport.peerBusy(last)

# --- requests -----------------------------------------------------------

proc start(mux: H2Mux, headers: seq[(string, string)], body: string,
           trailers: seq[(string, string)], streamed, sink: bool, cap: int,
           abort: CancelToken): H2Stream =
  ## Put a request in line. It is opened, in turn, as soon as the peer's
  ## MAX_CONCURRENT_STREAMS allows, so a burst of requests is queued, not refused.
  throwIfCancelled(abort)
  if not mux.takesRequests: raise mux.notSent()
  result = H2Stream(head: headers, streamed: streamed, sink: sink, cap: cap,
                    decompress: mux.decompress, begun: getMonoTime())
  if not streamed:
    result.body = body
    result.trailers = trailers
  mux.waiting.addLast result
  mux.idleSince = getMonoTime()
  mux.kick()

proc decode*(st: H2Stream, on: bool) = st.decompress = on
  ## Whether `readChunk` decodes, if that is not to be up to who opened the connection.
  ## Before the first chunk.

proc armAbort(mux: H2Mux, st: H2Stream, abort: CancelToken): int =
  if not abort.isNil:
    result = abort.armHook(proc() {.gcsafe, raises: [].} =
      mux.giveUp(st, newException(RequestCancelledError, "navi: request cancelled")))

proc pulledInTime(st: H2Stream, pull: Future[string]): Future[bool] {.async.} =
  ## Wait for a producer's chunk, but no longer than the stream wants one: a peer that
  ## answered, reset the stream or went away must not have to wait for the next chunk
  ## before the caller learns of it. A chunk that nobody wants any more is cancelled
  ## (chronos) or ignored when it comes.
  if not pull.finished and not st.over:
    let ready = newFuture[void]("h2mux.pull")
    st.pulled = ready
    onPulled(pull, finish ready)
    try: await ready
    finally:
      st.pulled = nil
      if not pull.finished: dropPull(pull)
  return pull.finished

proc upload(mux: H2Mux, st: H2Stream, bodyStream: BodyProducer,
            asyncStream: be.AsyncBodyProducer,
            trailers: LateTrailers) {.async.} =
  ## Send what the producer gives, the next chunk only once the previous one is written,
  ## so that about one chunk is in memory. "" ends the body. Stops when the stream is over:
  ## a peer that answers early does not want the rest. `asyncStream` outranks `bodyStream`.
  if not await mux.written(st, 0): return      # a request in line has nothing to pull yet
  while not st.over:
    var chunk: string
    # single-threaded client; the producer need not be gcsafe (see engine). An async one is
    # a bare closure (no chronos raises annotation); navi's contract is that it raises at
    # most CatchableError. Discharge chronos's strict effects here.
    try:
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          holdingDefects:
            if asyncStream != nil:
              let pull = asyncStream()
              if not pull.finished and not await st.pulledInTime(pull): return
              chunk = await pull
            else: chunk = bodyStream()
    except CatchableError as e:
      raiseCancellation(e)
      if st.over: return                       # it is the outcome that counts by now
      raise e
    if st.over: return
    if chunk.len == 0:
      mux.h2.stageEnd(st.id, trailers())
      mux.kick()
      return
    let goal = mux.h2.stage(st.id, move chunk)
    if not await mux.written(st, goal): return

template whileWanted(mux: H2Mux, st: H2Stream, abort, body: untyped) =
  ## Run `body` for the one who waits for `st`, and give that up if it fails: it was
  ## cancelled, or the producer raised.
  let hook = mux.armAbort(st, abort)
  try: body
  except CatchableError as e:
    mux.giveUp(st, e)
    raise e
  finally: abort.disarmHook(hook)

template awaitHead(st: H2Stream) =
  ## Until `st` is over, or its headers are in (`sink`).
  while not (st.over or st.headersIn): await st.parked()

template carryOut(mux: H2Mux, st: H2Stream, bodyStream, asyncStream, requestTrailers,
                  abort: untyped) =
  ## Send a streamed body and wait until `st` is over, or its headers are in (`sink`).
  mux.whileWanted(st, abort):
    if bodyStream != nil or asyncStream != nil:
      let fields = requestTrailers
      await mux.upload(st, bodyStream, asyncStream,
        proc(): seq[(string, string)] {.gcsafe, raises: [].} = fields)
    awaitHead(st)

proc discardBody*(mux: H2Mux, st: H2Stream) {.async.} =
  ## End a stream whose headers are in, but whose body nobody wants: with its last frames
  ## if they come soon, else with a reset.
  if not st.over and mux.framed(st, wholeRequest) and mux.h2.skim(st.id, maxDiscardBytes):
    let ends = deadlineAfter(discardMs)
    try:
      while not st.over:
        let leftMs = remainingMs(ends)
        if leftMs <= 0 or not await settles(st.parked(), leftMs): break
    except CatchableError as e:
      mux.giveUp(st, e)
      raise e
  mux.dropStream(st)

proc request*(mux: H2Mux, headers: seq[(string, string)], body: string,
              bodyStream: BodyProducer = nil,
              trailers: seq[(string, string)] = @[],
              asyncStream: be.AsyncBodyProducer = nil,
              cap = -1, abort: CancelToken = nil,
              superseded: Superseded = nil): Future[ref H2Response] {.async.} =
  ## Send a request and wait for the whole response, which is a `ref` because a future
  ## would copy the body. When `bodyStream` is set the body is
  ## streamed chunk by chunk instead of `body`; `asyncStream` (awaited per chunk) outranks
  ## both. `cap` is the requesting client's `maxResponseBytes` (see `H2Stream.cap`).
  ## `abort` (`Request.abort`) gives the request up.
  ##
  ## If `superseded` holds for the headers, they are all there is to the response, and it
  ## does not matter how it goes on.
  let st = mux.start(headers, body, trailers, bodyStream != nil or asyncStream != nil,
                     sink = false, cap, abort)
  st.superseded = superseded
  mux.carryOut(st, bodyStream, asyncStream, trailers, abort)
  if st.unwanted:
    mux.whileWanted(st, abort): await mux.discardBody(st)
    throwIfCancelled(abort)
  elif st.error != nil: raise st.error
  new result
  result[] = move st.resp

proc sendAndReadHeaders*(mux: H2Mux, headers: seq[(string, string)], body: string,
                         bodyStream: BodyProducer = nil,
                         trailers: seq[(string, string)] = @[],
                         connectTunnel = false,
                         asyncStream: be.AsyncBodyProducer = nil,
                         cap = -1,
                         abort: CancelToken = nil): Future[H2Stream] {.async.} =
  ## Like `request`, but returns as soon as the response headers are in (`respSnapshot`),
  ## with the body to be read by `readChunk` or `drainDownload`. The split lets a
  ## pull-based caller inspect status/headers before deciding to drain. What arrives
  ## before that is bounded by the receive window.
  ##
  ## `connectTunnel` (RFC 8441 Extended CONNECT) leaves the send side open, with no body,
  ## for full-duplex tunnel DATA (see `tunnelSend`).
  ##
  ## `abort` gives the stream up until this returns; from then on the caller has to see to
  ## it.
  let st = mux.start(headers, body, trailers,
                     connectTunnel or bodyStream != nil or asyncStream != nil,
                     sink = true, cap, abort)
  st.tunnel = connectTunnel
  mux.carryOut(st, bodyStream, asyncStream, trailers, abort)
  if st.error != nil and not st.headersIn: raise st.error
  return st

proc openRequest*(mux: H2Mux, headers: seq[(string, string)], body: string,
                  trailers: seq[(string, string)] = @[], produced = false,
                  cap = -1): H2Stream =
  ## Start a request and return at once: it is sent while the response is read.
  ## `awaitHeaders` waits for that. The body is `body`, or with `produced` what `uploadBody`
  ## is given.
  mux.start(headers, body, trailers, produced, sink = true, cap, nil)

proc uploadBody*(mux: H2Mux, st: H2Stream, source: be.AsyncBodyProducer,
                 trailers: LateTrailers): Future[void] =
  ## Send what `source` gives, up to "", and then `trailers` as the body of a stream that
  ## `openRequest` started. Raises what these two raise and leaves the stream to the caller,
  ## whose `dropStream` tells the peer that the request was cut short.
  mux.upload(st, nil, source, trailers)

proc requestFramed*(mux: H2Mux, st: H2Stream): bool = mux.framed(st, wholeRequest)
  ## Whether the whole request, with its end, is written or about to be.

proc requestWritten*(mux: H2Mux, st: H2Stream): Future[bool] =
  ## Wait until the whole request, with its end, has been written. False if the stream or
  ## the connection ended before that.
  mux.written(st, wholeRequest)

proc uploading*(st: H2Stream): bool = not st.over
  ## Whether more of the request body is wanted.

proc awaitHeaders*(mux: H2Mux, st: H2Stream, abort: CancelToken = nil) {.async.} =
  ## Wait until the response headers of `st` are in (`respSnapshot`). Raises if there will
  ## be none; the stream has then ended, as it has if this is cancelled or `abort` trips.
  mux.whileWanted(st, abort): awaitHead(st)
  if st.error != nil and not st.headersIn: raise st.error

proc respSnapshot*(st: H2Stream): H2Response = st.resp
  ## Status and headers of a stream once they are in.

proc trailers*(st: H2Stream): seq[(string, string)] = st.resp.trailers
  ## The trailers, once the body has been read to its end.

proc openWindow(mux: H2Mux, st: H2Stream) =
  ## Give back to the peer what `st` took from its window, once all of it is decoded: the
  ## puller paces the peer. (The connection's window never waits for a puller.)
  if st.over or st.decoder.pending or st.unacked == 0: return
  mux.control.add mux.h2.ackRecv(st.id, st.unacked)
  st.unacked = 0
  mux.kick()

proc readChunk*(mux: H2Mux, st: H2Stream): Future[string] {.async.} =
  ## Pull one decoded body chunk of `st`, or "" once the stream ends. Raises on reset /
  ## oversized / unprocessed / gone, which ends the stream. The receive window is
  ## acked per chunk, so a slow puller backpressures the peer.
  try:
    while true:
      if st.decoder.pending:
        if st.decoder.expanding:
          await be.fairYield()
          if not st.decoder.pending: continue          # given up meanwhile
        # CappedDecoder enforces the decoded-size cap (and truncation) here, matching
        # the sync single-connection h2 path -- a bare StreamDecoder let a compression
        # bomb bypass maxResponseBytes on this (default async/chronos) path.
        let decoded = st.decoder.step()
        mux.openWindow(st)
        if decoded.len > 0: return decoded
      elif st.chunks.len > 0:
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
        let raw = st.chunks.popFirst()
        mux.drainSpent += raw.len
        if not st.decoding:
          st.decoding = true
          st.decoder = initCappedDecoder(st.decompress,
                                         if st.cap >= 0: st.cap else: mux.cap)
        st.unacked += raw.len
        st.decoder.feed(raw, st.resp.headers.contentEncoding)
        mux.openWindow(st)             # it may be of no use, as behind the end of a `br`
      elif st.over:
        if st.error != nil: raise st.error
        if st.decoding and not st.decoder.streamComplete:
          raise newException(IOError, truncatedBodyErr)  # compressed stream cut short
        return ""
      else:
        mux.drainSpent = 0                             # parking: the loop turns anyway
        await st.parked()
  except CatchableError as e:
    mux.giveUp(st, e)
    raise e

proc drainDownload*(mux: H2Mux, st: H2Stream, sink: BodySink): Future[void] {.async.} =
  ## Pull chunks and `await` them into the sink (so the peer is paced by the sink --
  ## backpressure) until the stream ends. A sink error ends the stream.
  while true:
    let c = await mux.readChunk(st)
    if c.len == 0: break
    # single-threaded client; the sink need not be gcsafe (see engine). `c` is a
    # native `string`, moved into the sink's async env with no copy. The sink is a
    # bare closure (portable to js), so it carries no chronos raises annotation;
    # navi's contract is that it raises at most CatchableError -- assert that here.
    try:
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          await sink(c)
    except CatchableError as e:
      mux.giveUp(st, e)
      raise e

# --- tunnels ------------------------------------------------------------

proc tunnelEnd*(mux: H2Mux, e: ref CatchableError): ref CatchableError =
  ## What the failure `e` of a tunnel means: a `TimeoutError` if the peer was silent for
  ## `timeouts.read`, answered no PING or has stopped taking data, nil if the tunnel or its
  ## connection is simply gone (reset, GOAWAY, hung up), else `e`.
  if e of response.TimeoutError: e
  elif mux.pingLost: newException(response.TimeoutError, mux.readerError)
  elif mux.readerError.len > 0: e                  # say, a TLS record that is corrupt
  elif e of IOError: nil
  else: e

proc openConnect*(mux: H2Mux, headers: seq[(string, string)]): Future[H2Stream] {.async.} =
  ## Open an Extended CONNECT (RFC 8441) tunnel stream and return it once the
  ## response headers arrive (send side left open). The caller checks
  ## that `respSnapshot.status` is 2xx, then uses `tunnelSend` / `tunnelRecv`.
  ## Waits for the peer's SETTINGS and requires ENABLE_CONNECT_PROTOCOL first
  ## (RFC 8441), so an origin that does not support it fails fast and clearly.
  await mux.settingsSeen
  if not mux.alive:
    if mux.readTimedOut or mux.pingLost:
      raise newException(response.TimeoutError, mux.readerError)
    raise newException(IOError, "navi: http/2 connection closed")
  if not mux.h2.peerAllowsConnect:
    raise newException(ProtocolError,
      "navi: server does not support WebSocket over HTTP/2 " &
      "(no SETTINGS_ENABLE_CONNECT_PROTOCOL); use an h1 WebSocket")
  try: return await mux.sendAndReadHeaders(headers, "", connectTunnel = true)
  except IOError as e: raise (if mux.pingLost: mux.tunnelEnd(e) else: e)

proc tunnelSend*(mux: H2Mux, st: H2Stream, data: string) {.async.} =
  ## Send `data` as DATA frames on a tunnel stream (never END_STREAM) and wait until it is
  ## written, which takes room in the peer's window. Tunnel bytes go out in the order of
  ## the calls. Raises if the tunnel ends before all of `data` is out. An end that comes
  ## later, even while the write is under way, is for `tunnelRecv` to tell.
  if not st.over:
    let goal = mux.h2.stage(st.id, data)
    if await mux.written(st, goal): return
  if st.error != nil: raise st.error
  raise newException(IOError, "navi: http/2 stream closed")

proc tunnelRecv*(mux: H2Mux, st: H2Stream): Future[string] =
  ## One inbound tunnel chunk, or "" once the peer half-closes. For what it raises see
  ## `tunnelEnd`.
  mux.readChunk(st)

proc tunnelClose*(mux: H2Mux, st: H2Stream) {.async.} =
  ## Half-close the send side (END_STREAM) if still open, behind what was sent before. The
  ## caller then closes the whole mux (a WebSocket owns a dedicated h2 connection).
  if st.over: return
  mux.h2.stageEnd(st.id)
  discard await mux.written(st, high(int))
