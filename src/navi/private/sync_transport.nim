## The h1/h2 transport of the sync client's buffered requests. `include`d by navi.nim
## after stream_upload; shares its imports. Not a standalone module.

proc serveOnce(client: Navi, pc: var PooledConn[Conn], req: Request, sink: BodySink,
               key: string, userSink: BodySink, gate: SinkGate): Response =
  ## Run one request/response over the pooled connection `pc`, reused or freshly opened,
  ## then return `pc` to the idle pool if it may be kept, else close it. `pc.h2` set means
  ## an established h2 connection; otherwise HTTP/1.1, unless the transport has just
  ## negotiated "h2", in which case the h2 connection is initialized and its client
  ## preamble sent first.
  ##
  ## The response is read while the body goes out: a server that has its answer may stop
  ## reading, or close, and one that comes back complete is returned whatever became of
  ## the rest of the body. Only a request that went out in full leaves an http/1.1
  ## connection fit for another.
  ##
  ## The caller must guard the call so a raised exchange closes the transport before
  ## re-raising; the pool/close below runs only on success, so a pooled connection is
  ## never double-closed.
  let gated = userSink != nil and gate != nil
  let decompress = req.settings.wantsDecompress
  let cap = req.settings.maxResponseBytes
  let up = newUpload(req, cancel = req.abort)
  var keep = false
  if pc.h2 != nil or pc.transport.protocol == "h2":
    if pc.h2 == nil:
      # `sharedConnCap`, not `config.maxResponseBytes`: a pooled h2 connection
      # outlives the request that opened it and is shared with an `sse()` view,
      # whose cap is 0 (#466). It is only the connection default -- every request
      # registers its own cap on its own stream.
      pc.h2 = initH2Conn(client.sharedConnCap, client.config.h2StreamWindow,
                         client.config.h2ConnWindow)
      pc.transport.sendAll(pc.h2.preamble())
    let d = h2OpenDuplex(pc.transport, pc.h2, req, up, cap)
    let head = toResponse(pc.h2.respSnapshot(d.sid))
    if gate.superseded(head.status, head):
      d.h2Discard()
      result = passed(head)
    else:
      result = h2Finish(d, pc.h2, d.sid, head, (if gated: userSink else: sink),
                        (if gated: gate else: nil), decompress, cap)
    keep = d.finish() and pc.h2.canReuse
  else:
    var parser: H1Parser
    let d = h1OpenDuplex(pc.transport, req, up, streaming = sink != nil or gated, parser)
    if gate.superseded(parser.status, parser.toResponse()):
      keep = d.h1Discard(parser)
      result = passed(parser.toResponse())
    elif gated:
      result = h1GatedFinish(d, parser, userSink, gate, keep, decompress, cap)
    else:
      h1DrainBody(d, parser, sink, keep, decompress, cap)
      result = parser.takeResponse()
    keep = d.finish() and d.sent and keep
  if not (keep and pushIdle(client.pool, key, pc)):
    pc.transport.close()

proc poolTransport(client: Navi, req: Request, sink: BodySink, userSink: BodySink,
                   gate: SinkGate): Response =
  ## Reuse a pooled connection (http/1.1 or a persistent h2 connection) or open a fresh
  ## one, negotiating the protocol via ALPN. One request at a time per connection.
  ## `userSink`/`gate` (when set) stream the FINAL response body to the caller's gated
  ## sink; nil for the buffered/stream() paths.
  var rq = req
  let proxy = resolveProxy(rq.settings, rq.url)
  rq.applyProxy(proxy)
  rq.settings.enforceCleartext(rq.url)
  let key = connKey(rq.url, proxy)

  var (found, pc) = client.takeIdle(key, rq.settings.http)
  if found:
    # navi's live-config contract: `rq.settings.timeouts.*` are read per request,
    # so a connection taken from the idle pool must adopt the CURRENT read timeout
    # and per-attempt total deadline, not the ones it was opened with (issue #360).
    let deadline = initRetryDeadline(totalMsFor(rq.settings, rq))
    rearm(pc.transport, rq.settings.readMs, totalMsFor(rq.settings, rq))
    try:
      return client.serveOnce(pc, rq, sink, key, userSink, gate)
    except CatchableError as e:
      pc.transport.close()                # pooled connection was stale
      # A half-delivered gated body must never be replayed onto a fresh connection
      # (it would double-feed the sink): once the sink has been fed, propagate.
      if gate != nil and gate.fed: raise
      # Fall through to a fresh connection only when replaying is safe (matching Go
      # net/http; RFC 9110 9.2.2). The error type carries the pre/post-response and
      # proven/ambiguous distinction: `replayableAfterError` replays an idempotent
      # method, a proven-unprocessed error (`UnprocessedError`), or an Idempotency-Key-
      # vouched keep-alive race (`KeepAliveRaceError`). A non-idempotent method without
      # a key, or a post-response truncation, is not replayed. A non-replayable streamed
      # body (`bodyStream`) is never retried (its producer cannot rewind).
      if not (isReplayable(req) and replayableAfterError(req, e)): raise
      rq.deadlineMs = deadline.nextHopMs

  var replays = ord(found)
  let deadline = initRetryDeadline(totalMsFor(rq.settings, rq))
  while true:
    var npc = PooledConn[Conn](transport:
      client.dial(rq, proxy, totalMsFor(rq.settings, rq)))
    # A failed exchange closes the just-opened transport before re-raising, instead of
    # leaking the fd/TLS handle.
    try: return client.serveOnce(npc, rq, sink, key, userSink, gate)
    except CatchableError as e:
      npc.transport.close()
      if replays >= maxReplays or (gate != nil and gate.fed) or
         not (isReplayable(req) and replayableOnFresh(req, e)): raise
      inc replays
      rq.deadlineMs = deadline.nextHopMs
