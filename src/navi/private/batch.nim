## Parallel batch requests over HTTP/2 multiplexing.
## `include`d by navi.nim (the sync entry); shares its imports, the `Navi`
## type, and the pooled-transport engine. Not a standalone module.

# --- Parallel batch requests (HTTP/2 multiplexing) ---

type
  BatchItem = object
    idx: int          ## position in the caller's target list
    req: Request
    attempt, hops: int
    attemptMs: int    ## what is left of `timeouts.attempt` for this attempt, all its
                      ## hops included; 0 at the start of one. It runs only while the
                      ## item's own group is served
    origin: string    ## of the target, the only one to get an answer to a digest challenge
    answered: bool    ## the Authorization header answers one
    jarCookie: bool   ## the Cookie header is the jar's, not one of the config
    lastResp: Response  ## the most recent response; returned in place of a retry that
                        ## the total-deadline budget no longer allows (issue #359)
    unanswered: bool    ## the last attempt ended in an error, so there is no `lastResp`

  BatchOutcome = object
    ## What became of one request in `transportGroup`: `resp` counts only if `arrived`.
    arrived: bool
    resp: Response
    error: ref CatchableError   ## why it did not; nil if it was never sent either
    replayed: bool              ## sent again already, after an error that proves nothing

proc settle(h2: H2Conn, sid: uint32, outcome: var BatchOutcome) =
  ## Record how stream `sid` ended, by the same rules as for a single request.
  let terminal = h2Terminal(h2, sid)
  var resp = h2.takeResponse(sid)
  try:
    raiseH2Terminal(terminal)
    outcome.resp = toResponse(move resp)
    outcome.arrived = true
  except CatchableError as e: outcome.error = e

type H2Turn = object
  ## A stream of `runH2`.
  k: int             ## index into `members`
  asked: bool        ## whether the response is `superseded`
  passing: bool      ## it is, and has its outcome. Only the end of the stream is waited
                     ## for, until `ends`
  ends: MonoTime

proc gateOf(item: BatchItem, ends: RetryDeadline): SinkGate =
  ## What `performRequest` and `followRedirects` tell the transport, for one of a batch.
  ##
  ## With a deadline it depends on the others as well whether there is time for a retry, and
  ## if not, the caller gets the response after all. So a body that does end soon is kept.
  SinkGate(attempt: item.attempt, policy: item.req.settings.retry, ends: ends,
           retryReplayable: isReplayable(item.req), retryVerb: item.req.verb,
           hops: item.hops, redirectLimit: item.req.settings.redirectLimit,
           hopReplayable: isReplayable(item.req), hopVerb: item.req.verb,
           digestReady: item.req.settings.auth.kind == akDigest and
             not item.req.headers.contains("authorization") and
             originKey(item.req.url) == item.origin)

proc hasPassed(h2: H2Conn, sid: uint32, t: var H2Turn, gate: SinkGate,
               outcome: var BatchOutcome): bool =
  ## For a stream that has not ended: whether it is done with all the same.
  if not t.asked and h2.headersReady(sid):
    t.asked = true
    let head = toResponse(h2.respSnapshot(sid))
    if gate.superseded(head.status, head):
      outcome.resp = passed(head)
      outcome.arrived = true
      t.passing = h2.skim(sid, maxDiscardBytes)
      if not t.passing: return true
      t.ends = deadlineAfter(discardMs)
  t.passing and remainingMs(t.ends) <= 0

proc runH2(client: Navi, pc: PooledConn[Conn], fresh: bool, items: seq[BatchItem],
           members, open: seq[int], gates: seq[SinkGate], outcomes: var seq[BatchOutcome]):
           tuple[reusable: bool, fault: ref CatchableError] =
  ## Send the requests `open` (indices into `members`) over one h2 connection, as many at
  ## a time as the server allows. Returns when each of them has an outcome or the
  ## connection takes no more; `fault` is what it broke down with, if anything was raised.
  let (conn, h2) = (pc.transport, pc.h2)
  var
    inFlight: Table[uint32, H2Turn]
    next = 0                       ## the first of `open` that has no stream yet
    ended, deaf = false            ## the peer has closed, or takes nothing any more

  proc put(data: string) =
    ## What the server sent before it closed is still worth reading, so a failed write
    ## ends only the writing.
    if data.len == 0 or deaf: return
    try: conn.sendAll(data)
    except TimeoutError: raise
    except IOError, OSError: deaf = true

  proc receive() =
    var waitMs = high(int)
    for t in inFlight.values:
      if t.passing: waitMs = min(waitMs, remainingMs(t.ends))
    let got = if waitMs < high(int): conn.recvWithin(waitMs) else: (false, conn.recvSome())
    if got.timedOut: discard
    elif got.data.len == 0: ended = true
    else: put(h2.feed(got.data))

  try:
    # The server's SETTINGS come first, and with them the number of streams it allows:
    # a large batch that did not wait for them would have the excess reset.
    if fresh: receive()
    while not ended and h2.connError.len == 0:
      while next < open.len and not deaf and h2.canReuse and
            inFlight.len < h2.maxConcurrentStreams:
        template req: Request = items[members[open[next]]].req
        let sid = h2.openStream()
        h2.setStreamMaxBody(sid, max(client.config.maxResponseBytes, 0))
        inFlight[sid] = H2Turn(k: open[next])
        put(h2.encodeRequest(sid, h2HeaderList(req), req.body))
        inc next
      if inFlight.len == 0 and (next == open.len or deaf or not h2.canReuse): break
      receive()
      var finished: seq[uint32]
      for sid, t in inFlight.mpairs:
        if h2.streamDone(sid):
          if t.passing:
            var whole: BatchOutcome
            h2.settle(sid, whole)
            if whole.arrived: outcomes[t.k].resp = move whole.resp
          else: h2.settle(sid, outcomes[t.k])
          finished.add sid
        elif h2.hasPassed(sid, t, gates[t.k], outcomes[t.k]):
          put(h2.resetStream(sid))
          finished.add sid
      for sid in finished: inFlight.del(sid)
    result.reusable = not ended and not deaf and h2.canReuse
  except CatchableError as e:
    result.fault = e
    for t in inFlight.values:
      if not t.passing: outcomes[t.k].error = e
    inFlight.clear()
  for sid, t in inFlight:
    if not t.passing: h2.settle(sid, outcomes[t.k])        # cut off

proc runH1(client: Navi, conn: Conn, items: seq[BatchItem], members, open: seq[int],
           gates: seq[SinkGate], outcomes: var seq[BatchOutcome]):
           tuple[reusable: bool, fault: ref CatchableError] =
  ## `runH2` for http/1.1: one request after the other, up to the first that fails or
  ## whose answer leaves the connection unfit for another.
  for i, k in open:
    let req = items[members[k]].req
    var parser: H1Parser
    try:
      let d = h1OpenDuplex(conn, req, newUpload(req), streaming = false, parser)
      var dropped = gates[k].superseded(parser.status, parser.toResponse())
      if dropped:
        result.reusable = d.h1Discard(parser)
        dropped = not parser.finished
      else:
        h1DrainBody(d, parser, BodySink(nil), result.reusable,
                    client.config.wantsDecompress, client.config.maxResponseBytes)
      result.reusable = d.finish() and d.sent and result.reusable
      outcomes[k].resp = if dropped: passed(parser.toResponse())
                         else: parser.takeResponse()
    except CatchableError as e:
      outcomes[k].error = e
      return (false, e)
    outcomes[k].arrived = true
    if i < open.high and not (result.reusable and conn.quiet()):
      result.reusable = false
      return

proc transportGroup(client: Navi, items: seq[BatchItem],
                    members: seq[int], ends: RetryDeadline): seq[BatchOutcome] =
  ## Raw transport for one origin's requests (no policy). Multiplexes over a single h2
  ## connection when negotiated, else runs them one after the other on a kept http/1.1
  ## connection. Every request ends with a response or an error.
  ##
  ## Goes on with another connection for the requests that the last one did not take, or
  ## that the server says it did not process, for as long as each connection answers
  ## something, or up to `maxReplays` times if none does. After any other error a request
  ## is sent again once at most, if `replayableAfterError` allows it, and only if the
  ## connection had served a request before: it may have been closed while idle, as for a
  ## single request.
  result.setLen(members.len)
  let req0 = items[members[0]].req
  let url0 = req0.url
  let proxy = resolveProxy(client.config, url0)
  let key = connKey(url0, proxy)
  req0.settings.enforceCleartext(url0)
  let budgetMs = totalMsFor(client.config, req0)
  let deadline = deadlineAfter(budgetMs)
  var open: seq[int]
  for k in 0 ..< members.len: open.add k
  var gates: seq[SinkGate]
  for m in members: gates.add gateOf(items[m], ends)
  var firstTry = true
  var barren = 0               # connections in a row that answered nothing

  while open.len > 0:
    var pc: PooledConn[Conn]
    var pooled, connected, reusable = false
    var fault: ref CatchableError
    let leftMs = if budgetMs > 0: remainingMs(deadline) else: 0
    if firstTry:
      (pooled, pc) = client.takeIdle(key, req0.settings.http)
      firstTry = false
    try:
      if budgetMs > 0 and leftMs <= 0:
        raise newException(TimeoutError, "navi: request timed out")
      if pooled:
        # A pooled connection adopts the CURRENT config timeouts, not the ones it was
        # opened with, honoring navi's live-config contract (issue #360).
        rearm(pc.transport, client.config.readMs, leftMs)
      else:
        pc = PooledConn[Conn](transport: client.dial(req0, proxy, leftMs))
      connected = true
      try:
        if not pooled and pc.transport.protocol == "h2":
          # `sharedConnCap` (the connection DEFAULT), not `config.maxResponseBytes`: this
          # connection is pooled and may later serve an `sse()` view, whose cap is 0
          # (#466). Each request still registers its own cap on its own stream.
          pc.h2 = initH2Conn(client.sharedConnCap, client.config.h2StreamWindow,
                             client.config.h2ConnWindow)
          pc.transport.sendAll(pc.h2.preamble())
        (reusable, fault) =
          if pc.h2 != nil: client.runH2(pc, not pooled, items, members, open, gates, result)
          else: client.runH1(pc.transport, items, members, open, gates, result)
      finally:
        if not (reusable and pushIdle(client.pool, key, pc)): pc.transport.close()
    except CatchableError as e: fault = e

    var answered = false
    for k in open: answered = answered or result[k].arrived
    barren = if answered: 0 else: barren + 1
    let goOn = barren <= maxReplays
    var again: seq[int]
    for k in open:
      if result[k].arrived: continue
      let req = items[members[k]].req
      let e = result[k].error
      if e == nil:                             # never sent
        if answered or pooled or (goOn and connected and fault == nil and not req.noReplay):
          again.add k
        elif not connected or fault of TimeoutError: result[k].error = fault
        else:
          result[k].error = newException(UnprocessedError, "navi: request not sent: " &
            (if fault != nil: fault.msg else: "the server takes none on this connection"))
      elif isReplayable(req) and
           (if e of UnprocessedError: goOn and replayableOnFresh(req, e)
            else: (answered or pooled) and not result[k].replayed and
                  replayableAfterError(req, e)):
        result[k].replayed = not (e of UnprocessedError)
        result[k].error = nil
        again.add k
    open = again

proc parallel*(client: Navi, targets: openArray[string]): seq[Response] =
  ## Fetch many URLs (GET) concurrently. Same-origin requests are multiplexed
  ## over one HTTP/2 connection when the server supports h2, otherwise run
  ## sequentially, each through the policy layer (cookies, digest auth, decompression,
  ## redirects, retries). Non-2xx responses are returned (not raised) so every
  ## result is available; inspect `.ok`. A request that gets no response, once its
  ## retries are spent, raises its error, as it would by itself.
  ##
  ## When middleware is configured it wraps each request individually, which
  ## forgoes the shared-connection multiplexing (every request stands alone).
  result.setLen(targets.len)
  # `config.timeouts.total` bounds the whole batch (every round, its connects, and
  # the backoff sleeps between rounds), the same contract the single-request engine
  # honors via `RetryDeadline` (issue #359). Armed once, before the first round.
  let deadline = initRetryDeadline(client.config.totalMs)
  if client.config.middleware.len > 0:
    for i, target in targets:
      let req = buildRequest(client.config, GET, target)
      let ctx = NaviContext(req: req, clientv: client, deadline: deadline,
                        chain: client.config.middleware, settings: req.callSettings,
                        exchange: newExchange(nil))
      try:
        ctx.run()
        result[i] = ctx.res
      except HttpError as e:
        result[i] = e.response          # keep parallel's non-throwing contract
    return

  var pending: seq[BatchItem]
  for i, target in targets:
    let req = buildRequest(client.config, GET, target)
    pending.add BatchItem(idx: i, req: req, origin: originKey(req.url))

  while pending.len > 0:
    for pi in 0 ..< pending.len:
      validateRequest(pending[pi].req)       # CR/LF injection, also by a redirect
      # For a retry the jar may know more by now than for the try before it.
      if pending[pi].jarCookie: pending[pi].req.headers.del("cookie")
      pending[pi].jarCookie = not pending[pi].req.headers.contains("cookie")
      applyCookies(client.jar, pending[pi].req)
      pending[pi].req.applyProxy(resolveProxy(client.config, pending[pi].req.url))

    var groups: OrderedTable[string, seq[int]]
    for pi in 0 ..< pending.len:
      # The members of a group share its connection and so its budget. Those that are in
      # the middle of an attempt, after a redirect, go with those that have as much left.
      groups.mgetOrPut(originKey(pending[pi].req.url) & " " & $pending[pi].attemptMs,
                       @[]).add pi

    proc again(item: var BatchItem) =
      ## Another attempt, for which a digest answer is spent.
      inc item.attempt
      item.attemptMs = 0
      if item.answered: item.req.headers.del("authorization")
      item.answered = false

    var nextRound: seq[BatchItem]
    var retriers: seq[BatchItem]   # items that want another attempt after a backoff
    var backoff = 0
    for origin, members in groups:
      # The groups run one after the other: each gets what is left of the whole-batch
      # budget, capped by the per-attempt limit when set (issue #375).
      if deadline.isSpent: raiseTotalTimeout(client.config)
      let begun = pending[members[0]].attemptMs
      let attemptEnds = initRetryDeadline(if begun > 0: begun else: client.config.attemptMs)
      for m in members:
        pending[m].req.deadlineMs =
          effectiveAttemptMs(deadline.attemptBudgetMs, attemptEnds.attemptBudgetMs)
      var raw = client.transportGroup(pending, members, deadline)
      for m in members: pending[m].attemptMs = attemptEnds.attemptBudgetMs
      for k in 0 ..< members.len:
        var item = pending[members[k]]
        if not raw[k].arrived:
          # Policy as in `performRequest`.
          let e = raw[k].error
          if e.isFinal or
             not shouldRetryAfterError(item.attempt, isReplayable(item.req), item.req.verb,
                                       client.config.retry): raise e
          again(item)
          backoff = max(backoff, backoffMs(item.attempt, Response(), client.config.retry))
          item.unanswered = true
          retriers.add item
          continue
        var resp = move raw[k].resp
        let limits = initGiveUp(deadline.attemptBudgetMs, nil)
        decodeBody(resp, client.config): limits.check()
        storeCookies(client.jar, item.req.url, resp)
        let auth = if originKey(item.req.url) != item.origin: ""
                   else: digestAnswer(client.config.auth, item.req, resp)
        if auth.len > 0:               # as in `maybeDigest`, within the same attempt
          item.req.headers["authorization"] = auth
          item.answered = true
          nextRound.add item
          continue
        let location = resp.headers.get("location")
        # Same redirect gate and retry predicate the single-request engine uses
        # (followRedirects / shouldRetryAfterResponse in core), applied per batch
        # item so the shared connection can be reused for the round that follows.
        if shouldFollowRedirect(resp.status, item.hops, client.config.redirectLimit, location):
          item.req = redirectRequest(item.req, resp.status, location, item.answered)
          item.answered = false
          inc item.hops
          nextRound.add item
        elif shouldRetryAfterResponse(item.attempt, resp.status, isReplayable(item.req),
                                      item.req.verb, client.config.retry):
          again(item)
          backoff = max(backoff, backoffMs(item.attempt, resp, client.config.retry))
          item.lastResp = resp   # surface this if the deadline forbids the retry
          item.unanswered = false
          retriers.add item
        else:
          enforceMaxResponse(resp, client.config.maxResponseBytes)
          enforceProtocol(client.config, resp.httpVersion)
          result[item.idx] = resp
    # Bound the inter-round backoff by the remaining budget. When it is exhausted (or
    # a backoff sleep would overrun it) the retry candidates give up and their last
    # response is returned, matching the single-request engine's `if gotResp: break`;
    # one without a response is a timeout, as it is there.
    let sleepMs = backoffWithinDeadline(deadline, backoff)
    if sleepMs < 0:
      for item in retriers:
        if item.unanswered: raiseTotalTimeout(client.config)
        result[item.idx] = item.lastResp
    else:
      if sleepMs > 0: sleep(sleepMs)
      for item in retriers: nextRound.add item
    pending = nextRound
