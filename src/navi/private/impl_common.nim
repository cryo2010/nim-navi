## Shared native async client body, `include`d by private/asyncdispatch_impl.nim
## and private/chronos_impl.nim. The includer's prelude provides: the backend
## imports (Future/await/{.async.}/Conn/H2Mux/sleepAsync/withTimeout resolve
## there), claimEntry, `naviMwClosure`, `QuicConn`/`openQuicConn`, `msOf`, `guard`,
## `newAbort`, `sharedWait`, `giveUp` and `settlesWithin`; `kaRecv` is
## forward-declared here and defined per backend AFTER the
## include. Not a standalone module: do not `nim check` it directly.


template onAbort(abort: CancelToken, teardown: untyped): int =
  ## Have `teardown` run if the request is given up (`Request.abort`); the result is for
  ## `disarmHook`, once what it takes down is not the request's any more.
  if abort.isNil: 0
  else:
    abort.armHook(proc() {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        try: teardown
        except Exception: discard)

type
  Navi* = NaviRef  # an alias for the sake of `reset` and `Table.del`: see streamguard
  NaviContext* = ref object
    ## Carried through the middleware chain. A middleware reads and mutates it,
    ## then `await ctx.next()` runs the rest of the chain (which fills `res`).
    req*: Request            ## the outgoing request; modify it before `next`
    res*: Response           ## the response; set by `next`, adjust it after
    clientv: Navi            ## the owning client (see `client`)
    idx: int                 ## index of the next middleware to run
    asyncStream: AsyncBodyProducer  ## awaited pull-based upload producer, threaded
                             ## outside `req` (its Future type is backend-specific);
                             ## nil for a buffered/sync-streamed body. `next` forwards
                             ## it to the transport once the middleware chain is spent.
    userSink: BodySink       ## wrapped gated response sink (nil for a buffered call);
                             ## forwarded to the request core once the chain is spent
    gate: SinkGate           ## the sink's delivery gate (nil for a buffered call)
    abort: CancelToken       ## `Request.abort`, kept here because `req` is the
                             ## middleware's to replace
    cancel: CancelToken      ## the caller's own token, or nil
    givenUp: GiveUp          ## when the request counts as given up
    exchange: Exchange       ## for navi's own middleware
    chain: seq[NaviMiddleware]  ## `config.middleware` as it was when the call began, and
    settings: CallSettings   ## the other settings; `req` is the middleware's to replace
    deadline: RetryDeadline  ## `timeouts.total`, to see what still fits in: a wait, or a
                             ## retry. The guard around the request enforces it
    step: Step               ## the middleware that is running
  NaviMiddleware* = proc(ctx: NaviContext): Future[void] {.naviMwClosure.}
    ## A middleware step; may be async. A closure, so it can capture: read/modify
    ## `ctx.req`, `await ctx.next()` to proceed -- or skip it to short-circuit --
    ## then read/modify `ctx.res`. Write it as a plain `{.async.}` proc (identical
    ## spelling on every backend); a factory `proc bearer(token): NaviMiddleware`
    ## closes over config. The `gcsafe` chronos requires is carried by the
    ## `naviMwClosure` pragma, not this public type; chronos's strict-raises
    ## obligation is discharged in `next` (see the cast there).

  NaviConfig* {.requiresInit.} = object of NaviConfigBase
    ## `requiresInit`: build it with `initNaviConfig()`, not a bare `NaviConfig(...)`.
    middleware*: seq[NaviMiddleware]

  OrphanCloses = ref seq[Future[void]]
    ## The detached-teardown list, behind a ref so a client and any `sharedView` of
    ## it append to (and reap from) the same one (see `Navi.orphanCloses`).

  SharedConnect = ref object
    ## A connect to an origin that may speak h2, which every request to that origin
    ## waits for. It runs as a task of its own: the request that started it is one
    ## waiter among others and can give up without taking them with it. Only when the
    ## last waiter has left is the connect given up too.
    task: Future[void]       ## `runConnect`; never fails, and no waiter may cancel it
    stop: CancelToken        ## gives the connect up (asyncdispatch)
    waiting: int             ## the requests in `awaitConnect`
    mux: H2Mux               ## outcome: the connection, if the origin speaks h2
    conn: Conn               ## outcome: an http/1.1 connection, for one request ...
    unclaimed: bool          ## ... while this is set
    error: ref CatchableError  ## outcome: why there is no connection

  NaviRef = ref object
    config*: NaviConfig
      ## The client's live configuration. Mutate it to reconfigure between
      ## requests, e.g. `client.config.headers["authorization"] = "Bearer " & tok`;
      ## the change applies from the next request on (one that is under way goes
      ## on as it began). Exceptions: a connection keeps the `tls` that it was opened
      ## with, and the pool its sizes, so change those by building a new client (or
      ## `extend`), not in place.
    pool*: Pool[PooledConn[Conn]]
    jar*: CookieJar      ## nil: cookies are neither kept nor sent
    muxes: TableRef[string, H2Mux]              ## live shared h2 connections
    pendingMux: TableRef[string, SharedConnect] ## in-flight connects (coalescing)
    sseMuxes: TableRef[string, H2Mux]           ## the same, for this client's SSE
    ssePendingMux: TableRef[string, SharedConnect]  ## streams only (#466). An h2
                                                ## connection carries ONE read bound for
                                                ## every stream on it (the transport's,
                                                ## from `timeouts.read`), and an SSE
                                                ## stream has to run with none while the
                                                ## client's requests keep theirs, so the
                                                ## two cannot share a connection. The
                                                ## streams of one client DO share these
                                                ## with each other, so repeated `sse()`
                                                ## calls to one origin still cost one
                                                ## handshake. `nil` on a `sharedView`,
                                                ## whose own `muxes` IS this table.
    conns: ref seq[H2Mux]                       ## every h2 connection of this client that
                                                ## is not gone yet. The tables above say
                                                ## which one takes the next request; one
                                                ## that takes no more (replaced, or after a
                                                ## GOAWAY) may still have requests on it,
                                                ## and `close` ends those too. Shared with
                                                ## a `sharedView`.
    orphanCloses: OrphanCloses                  ## detached teardowns of displaced/evicted
                                                ## shared connections (h2 muxes, h3 conns);
                                                ## close() awaits them so their fds are
                                                ## reaped deterministically, not left to
                                                ## background draining (see trackOrphan).
                                                ## A ref, so a `sharedView` shares the one
                                                ## list and its owner's close() still reaps
                                                ## what the view orphaned (#466).
    owner: Navi                                 ## non-nil only on a `sharedView`: the client
                                                ## this handle borrows its connections from.
                                                ## A view must never be `close`d (that would
                                                ## tear down the owner's state) and reads its
                                                ## owner's config where a value has to be the
                                                ## owner's (see `sharedConnCap`).
    reaping: ref bool                           ## the task of `reapIdle` runs; shared with
                                                ## a `sharedView`
    idleGuard: StreamGuard                      ## releases what the client holds if it is
                                                ## dropped; nil on a `sharedView` (see
                                                ## `armIdleGuard`)
    when defined(naviHttp3):
      altSvc: AltSvcCache                       ## per-origin h3 discovery cache
      h3conns: TableRef[string, QuicConn]  ## live multiplexed h3 connections
      pendingH3: TableRef[string, Future[QuicConn]] ## in-flight h3 connects

proc initNaviConfig*(): NaviConfig =
  ## The only way to build a config (`NaviConfig` requires every field). Sets the
  ## safe defaults; override the fields you want, then pass it to `newNavi`.
  NaviConfig(
    prefixUrl: "", headers: initHeaders(), http: defaultHttpVersions, tls: defaultTls(),
    decompress: true, throwHttpErrors: true, maxRedirects: 20,
    retry: defaultRetryPolicy(), maxResponseBytes: 0, expectContinueMs: 0,
    auth: Auth(), proxy: "", unixSocket: "",
    maxIdleConns: 0, maxIdleConnsPerHost: 0, idleConnTimeout: 0,
    h2StreamWindow: 0, h2ConnWindow: 0,
    timeouts: Timeouts(h2KeepAlive: defaultH2KeepAliveMs), resolvedProxy: nil,
    middleware: @[])

when defined(naviHttp3):
  proc retireQuietly(qc: QuicConn, store: RootRef) {.async.} =
    ## `retire` for `spawnTask`: its future never fails.
    try: await qc.retire(store)
    except CatchableError: discard

proc newOrphanCloses(): OrphanCloses =
  ## A fresh (empty) detached-teardown list; one per real client.
  new(result)

template leaveToLoop(work: untyped) =
  ## For a guard: have the event loop run `work`. The garbage collector may be what drops
  ## the handle, in the middle of just about anything, and it cannot have a mux, a selector
  ## or the loop's own tables change under it.
  ##
  ## Not with `--mm:refc`, where a finalizer must not allocate: the collector goes on to
  ## free the new closure, or frees it twice later. Only `close` closes connections there.
  when not defined(gcRefc):
    runSoon(proc() {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        try: work
        except Exception: discard)

proc armIdleGuard(client: Navi) =
  ## Leak-guard: a client dropped without `close` still gives back what it holds. All that
  ## uses it (a request, a stream, a connect, an open WebSocket) also holds it, so by then
  ## its connections are idle, and nobody waits for them.
  ##
  ## The TLS contexts and sessions are only memory and go at once. The connections are
  ## left to the event loop (`leaveToLoop`), so a client dropped in a thread whose loop
  ## never runs again leaves them open. No-op after `close`. Not for a `sharedView`, which
  ## owns nothing.
  let (pool, conns) = (client.pool, client.conns)
  let (sessions, contexts) = (client.config.tls.sessionCache, client.config.tls.contextStore)
  when defined(naviHttp3):
    let h3conns = client.h3conns
  client.idleGuard = newStreamGuard(proc() {.gcsafe, raises: [].} =
    leaveToLoop:
      for pc in pool.drain(): closeSync(pc.transport)
      for mux in conns[]: mux.retire()
      conns[].setLen(0)
      when defined(naviHttp3):
        for qc in h3conns.values: spawnTask retireQuietly(qc, contexts)
        h3conns.clear()
    {.cast(gcsafe).}:
      try: releaseTls(sessions, contexts)
      except Exception: discard)

when not defined(naviHttp3):
  var h3BuildWarned {.threadvar.}: bool   # per-thread once-flag (a shared global races)

proc newNavi*(config = initNaviConfig()): Navi =
  when not defined(naviHttp3):
    # H3 in `http` is a silent no-op without -d:naviHttp3 (h1/h2 only); warn once.
    if H3 in config.http and not h3BuildWarned:
      h3BuildWarned = true
      stderr.writeLine("navi: config.http includes H3 but this build lacks " &
        "-d:naviHttp3; HTTP/3 will not be attempted (using h1/h2). Rebuild with " &
        "-d:naviHttp3 to enable HTTP/3.")
  var cfg = config
  cfg.tls.sessionCache = newTlsStore(cfg.tls)   # always its own cache, so a config
  cfg.tls.contextStore = newTlsCtxStore(cfg.tls) # cloned from another client (e.g.
                                                 # newNavi(other.config)) is isolated
  cfg.resolvedProxy = buildResolvedProxy(cfg)    # resolve env/proxy/NO_PROXY once (#361)
  result = Navi(config: cfg,
       pool: newPool[PooledConn[Conn]](cfg.idlePerHost, cfg.idleGlobal, cfg.idleTimeoutMs,
                                       quietIdle[Conn]),
       jar: newCookieJar(),
       muxes: newTable[string, H2Mux](),
       pendingMux: newTable[string, SharedConnect](),
       sseMuxes: newTable[string, H2Mux](),
       ssePendingMux: newTable[string, SharedConnect](),
       conns: new(seq[H2Mux]),
       orphanCloses: newOrphanCloses(),
       reaping: new(bool))
  when defined(naviHttp3):
    result.altSvc = newAltSvcCache()
    result.h3conns = newTable[string, QuicConn]()
    result.pendingH3 = newTable[string, Future[QuicConn]]()
  result.armIdleGuard()

proc extend*(client: Navi, config: NaviConfig): Navi =
  var merged = mergeBase(client.config, config)
  merged.middleware = client.config.middleware & config.middleware
  merged.tls.sessionCache = newTlsStore(merged.tls)  # its own cache, not the parent's
  merged.tls.contextStore = newTlsCtxStore(merged.tls)  # its own contexts too
  merged.resolvedProxy = buildResolvedProxy(merged)  # its own resolved proxy (#361):
                                                     # an extended client with a
                                                     # different proxy must not inherit
                                                     # the parent's cache
  result = Navi(config: merged,
       pool: newPool[PooledConn[Conn]](merged.idlePerHost, merged.idleGlobal, merged.idleTimeoutMs,
                                       quietIdle[Conn]),
       jar: (if client.jar == nil: nil else: newCookieJar()),
       muxes: newTable[string, H2Mux](),
       pendingMux: newTable[string, SharedConnect](),
       sseMuxes: newTable[string, H2Mux](),
       ssePendingMux: newTable[string, SharedConnect](),
       conns: new(seq[H2Mux]),
       orphanCloses: newOrphanCloses(),
       reaping: new(bool))
  when defined(naviHttp3):
    result.altSvc = newAltSvcCache()
    result.h3conns = newTable[string, QuicConn]()
    result.pendingH3 = newTable[string, Future[QuicConn]]()
  result.armIdleGuard()

proc sharedView(client: Navi, config: NaviConfig): Navi =
  ## A CONFIG-CARRYING VIEW of `client`: a second `Navi` handle that overrides the
  ## configuration (`config`) while sharing, by reference, every piece of connection
  ## and discovery state the owner has -- the pool, the cookie jar, the h3 connection
  ## tables, the Alt-Svc cache, and (through the copied config) the TLS session cache
  ## and context store. It exists because `sse` has to run its stream with the size cap
  ## and the read/total timeouts off, and `stream` reads those off `client.config` at
  ## call time; everything else about the stream must be the caller's (issue #466).
  ##
  ## The ONE thing a view does not share is the h2 mux table: its `muxes` is the
  ## owner's `sseMuxes`. An h2 connection has a single read bound for all of its
  ## streams -- the transport's, taken from the `timeouts.read` of whoever opened it,
  ## whose expiry fails the connection and every stream on it -- so a stream that must
  ## run unbounded cannot ride a connection the owner's bounded requests also use, in
  ## either direction. The views of one client all get the SAME table, so the streams
  ## of a client still share one h2 connection per origin with each other.
  ##
  ## NOT built with `newNavi`, which deliberately REPLACES `tls.sessionCache` and
  ## `tls.contextStore` on a copied config so a cloned config yields an isolated
  ## client. A view is the opposite: it must resume the owner's TLS sessions and reuse
  ## its contexts. `config` is therefore taken as given, with the owner's stores still
  ## in it -- so derive it from `client.config` and change only value fields.
  ##
  ## A view owns nothing, so it must never be `close`d: `close` would drain the
  ## owner's pool and tear down its shared connections. `owner` records the
  ## relationship, both as the marker that this is a view and so that a value which
  ## has to be the OWNER's (the response size cap bound into a shared connection, see
  ## `sharedConnCap`) can still be read. `sseMuxes`/`ssePendingMux` are left nil: a
  ## view has no streams of its own below it, and nil is what `muxTables` (which the
  ## owner's close/prune sweeps walk) reads as "this handle is the SSE table".
  result = Navi(config: config, pool: client.pool, jar: client.jar,
                muxes: client.sseMuxes, pendingMux: client.ssePendingMux,
                conns: client.conns, orphanCloses: client.orphanCloses,
                reaping: client.reaping, owner: client)
  when defined(naviHttp3):
    result.altSvc = client.altSvc
    result.h3conns = client.h3conns
    result.pendingH3 = client.pendingH3

iterator muxTables(client: Navi): TableRef[string, H2Mux] =
  ## Every h2 mux table reachable through this handle: its own, plus -- on a real
  ## client -- the separate table its SSE streams use (`sseMuxes`, see `sharedView`).
  ## `pruneDeadMuxes` goes through this, so an SSE connection is pruned exactly like a
  ## request connection (#466). A view yields one table: its `muxes` IS the owner's
  ## `sseMuxes`, and its `sseMuxes` is nil.
  yield client.muxes
  if client.sseMuxes != nil: yield client.sseMuxes

iterator pendingMuxTables(client: Navi): TableRef[string, SharedConnect] =
  ## The in-flight-connect twin of `muxTables`.
  yield client.pendingMux
  if client.ssePendingMux != nil: yield client.ssePendingMux

proc sameTable[A, B](a, b: TableRef[A, B]): bool =
  ## Reference identity for two `TableRef`s. `tables`' own `==` compares CONTENTS, so
  ## two freshly built empty tables belonging to unrelated clients compare equal under
  ## it: anything asserting that two handles share one table (`sharesConnections`) has
  ## to compare the references themselves.
  cast[pointer](a) == cast[pointer](b)

proc sharedConnCap(client: Navi): int =
  ## The DEFAULT response size cap to bind into a newly opened SHARED connection. On a
  ## `sharedView` that is the OWNER's cap, never the view's: a view lowers the cap to 0
  ## for its own per-handle decoding, and a connection it opens with 0 would be
  ## installed in the owner's table and silently serve the owner's later requests with
  ## no cap at all (#466). A real client answers with its own.
  ##
  ## For an h2 mux this is only a fallback: every request registers its OWN cap on its
  ## own stream (`H2Mux.request`/`sendAndReadHeaders` take it, and the sans-io
  ## connection applies it per stream), so the cap a mux was opened with never decides
  ## a request's. An h3 connection, which a view and its owner DO share, has no cap at
  ## all. A buffered request brings the REQUESTING client's (`requestOnConn`), and a
  ## streaming read, as of an SSE stream, is capped navi-side per chunk by
  ## `openStreamConn`'s `CappedDecoder`. So an SSE view, whose cap is 0,
  ## reads an unbounded stream over the owner's connection while the owner's own
  ## `stream()` on it still stops at the owner's cap. Sharing the h3 connection is
  ## safe in the other direction too, because an h3 connection has no
  ## connection-level READ bound a view and its owner could disagree on: the only
  ## bound `openQuicConn` installs is on the handshake (quic_async.nim's
  ## `handshakeMs`/`hsDeadline`, quic_chronos.nim's the same), and a request's own
  ## budget is the caller's `guard` above it.
  if client.owner != nil: client.owner.config.maxResponseBytes
  else: client.config.maxResponseBytes

proc close*(client: Navi): Future[void] {.async.} =
  ## Close all pooled connections and shared h2 connections, freeing their TLS
  ## contexts. Any in-flight request on a shared connection fails with
  ## `ClientClosedError`, an `IOError`.
  ## Optional but recommended when done with the client: one that is dropped instead gives
  ## the same things back, but only once the garbage collector finds it, and its connections
  ## only if the event loop of its thread runs again after that.
  ##
  ## The TLS session cache is closed for good. That is deliberate: a
  ## connection checked out rather than pooled (a live WebSocket, or an SSE stream on
  ## http/1.1) stays up across `close` and could otherwise still hand a late TLS 1.3
  ## ticket to a table nothing will ever free again (issue #441). The h2 connection
  ## this client's SSE streams share (`sseMuxes`, see `sharedView`) is torn down here
  ## too, and an SSE stream riding it is an in-flight request on it like any other, so
  ## closing the client ends that stream (#466): close the client when you are done
  ## with its streams, not while one is running.
  ##
  ## The client is closed for good: whatever still needs a new connection
  ## fails with `ClientClosedError`, and so does a connect that is under way, at once and
  ## without sending anything more. A connection already handed out (an open WebSocket, a
  ## request in progress on http/1.1) carries on until it is done.
  closeLifetime(client.config.tls.contextStore)    # first: nothing below waits for a peer
  for pc in client.pool.drain():
    await close(pc.transport)
  # Teardown of the shared-connection tables runs as a STABILIZING loop, not a single
  # pass, because a connect can resolve and cache its connection AFTER we drain the
  # tables. Two ways that happens: an in-flight coalesced connect resolving late
  # (issue #315), and -- the harder one the h3 chaos exposed -- under asyncdispatch a
  # request whose per-attempt timeout fired leaves its `getH3Conn`/resolveOrConnect
  # frame ABANDONED but still running in the background (asyncdispatch has no true
  # cancellation -- see guard); that frame finishes its `openQuicConn`/`connect` and
  # caches the fresh connection into `h3conns`/`muxes` after a single-pass close()
  # already drained them, orphaning the connection with its reader + fds where nothing
  # can ever reach it (the never-closed H3Conns the h3 chaos slowbody/stall timeouts
  # accreted, one leaked UDP socket + wake-pipe pair each). So we drain, yield the loop
  # a tick to let any such straggler land, and repeat until a full pass finds every
  # table stable-empty. Each pass snapshots-then-clears before awaiting a close, so an
  # in-flight request's error path deleting its own entry mid-await cannot trip the
  # tables' "length changed while iterating" defect. The `sweeps >= 64` cap bounds the
  # loop so a pathologically self-refilling table can never spin forever; in practice
  # one or two passes suffice (a straggler lands, gets reaped the next pass).
  var sweeps = 0
  while true:
    inc sweeps
    var connects: seq[SharedConnect]
    for t in client.pendingMuxTables:          # the request table AND the SSE one (#466)
      for sc in t.values: connects.add sc
      t.clear()
    for sc in connects: await sharedWait(sc.task)   # it caches its h2 connection below
    for t in client.muxTables: t.clear()
    while client.conns[].len > 0:              # SSE muxes too, and those that only finish
      let mux = client.conns[].pop()           # what they have: `close` leaves no fd and
      await mux.close(clientClosed = true)     # ends a running stream (#466)
    when defined(naviHttp3):
      var pendingConns: seq[Future[QuicConn]]
      for f in client.pendingH3.values: pendingConns.add f
      client.pendingH3.clear()
      for f in pendingConns:
        try:
          let qc = await f
          if qc != nil: await qc.closeConn(clientClosed = true)
        except CatchableError: discard
      var connList: seq[QuicConn]
      for qc in client.h3conns.values: connList.add qc
      client.h3conns.clear()
      for qc in connList:
        await qc.closeConn(clientClosed = true)
    # Reap every displaced/evicted shared connection whose teardown was detached off
    # the request path (trackOrphan): a QuicError-evicted h3 conn or a race-displaced
    # h2 mux. Under asyncdispatch these detached futures are NOT reliably driven to
    # completion by background draining before the process samples its fds, so awaiting
    # them here makes close() deterministic instead of leaving one un-closed connection
    # per eviction.
    while client.orphanCloses[].len > 0:
      let batch = client.orphanCloses[]
      client.orphanCloses[].setLen(0)
      for f in batch:
        try: await f
        except CatchableError: discard
    # This pass drained every table. Yield one tick so any abandoned background connect
    # (asyncdispatch has no true cancellation, so a timed-out request's
    # `getH3Conn`/connect frame finishes and caches its fresh connection LATER) can
    # land in a table before we re-check. Loop again only if a straggler materialised;
    # a stable-empty pass, or the sweep cap, ends the loop.
    await sleepAsync(msOf(0))   # msOf: 0 for asyncdispatch, 0.milliseconds for chronos
    var refilled = client.orphanCloses[].len > 0
    for t in client.pendingMuxTables: refilled = refilled or t.len > 0
    refilled = refilled or client.conns[].len > 0
    when defined(naviHttp3):
      refilled = refilled or client.pendingH3.len > 0 or client.h3conns.len > 0
    if not refilled or sweeps >= 64: break
  releaseTls(client.config.tls.sessionCache, client.config.tls.contextStore)

proc clearTlsSecrets*(client: Navi) =
  ## Zero the TLS key material navi is holding for this client: `tls.password`,
  ## `tls.keyPem` and `tls.certPem` on `client.config` are overwritten and emptied
  ## (issue #438). Optional, and only worth calling in a long-running process that
  ## presents a client certificate: without it those strings stay in the heap for
  ## the client's whole lifetime, where a core file, a heap dump or a
  ## memory-disclosure bug reads the passphrase and the PEM private key in
  ## cleartext, long after OpenSSL has the decrypted key and navi has no further
  ## use for them.
  ##
  ## Call it once the client is built; it does not need a request to have been
  ## made. The remaining TLS contexts are built here, eagerly, before the wipe --
  ## navi normally builds one lazily per ALPN shape on first connect, and a
  ## context built after the wipe would have no credential to install. So this can
  ## raise what a first connect would have raised: a `ValueError` for a malformed
  ## or mismatched credential, an `IOError` for an unreadable file. The client
  ## works normally afterwards, mTLS included, and calling it again is a no-op.
  ##
  ## It clears NAVI's copy only. `newNavi` copies the config by value, so the
  ## `NaviConfig` you built and any `TlsConfig` you kept still hold the secret and
  ## are beyond navi's reach; wipe those yourself with
  ## `cfg.tls.clearTlsSecrets()`. `extend` likewise copies the merged config into
  ## the derived client, which builds its own contexts: clear the derived client
  ## too, and derive it BEFORE clearing the parent, or the derived client inherits
  ## a config with no credential in it at all.
  ##
  ## Refused with a `ValueError` while HTTP/3 is enabled on an `-d:naviHttp3`
  ## build and there is something to clear: the h3 driver builds its TLS context
  ## per connection straight from these fields and keys its context cache on their
  ## values (#454), so wiping them would break mTLS over h3 on the next
  ## connection instead of at a point you could see. Drop `H3` from
  ## `config.http` if you want the wipe, or keep the material. A closed client has no
  ## next connection, so there the wipe always goes through.
  if client.config.tls.password.len == 0 and
     client.config.tls.keyPem.len == 0 and
     client.config.tls.certPem.len == 0:
    return                                   # nothing in memory to clear
  when defined(naviHttp3):
    if client.config.wantsH3 and not client.config.tls.contextStore.isClosed:
      raise newException(ValueError,
        "navi: clearTlsSecrets cannot wipe the credential while HTTP/3 is " &
        "enabled -- the h3 driver rebuilds its TLS context from " &
        "tls.certPem/keyPem/password per connection. Remove H3 from " &
        "config.http, or keep the material in memory.")
  prebuildTlsContexts(client.config.tls)     # nothing may need it after the wipe
  clearTlsSecrets(client.config.tls)

when defined(naviHttp3):
  proc h3ConnCount*(client: Navi): int = client.h3conns.len
    ## Live multiplexed HTTP/3 connections; for tests/introspection.

proc trackOrphan(orphans: OrphanCloses, fut: Future[void]) =
  ## Retain a detached teardown future (an orphan mux/h3-conn close) so `close()`
  ## can await it, instead of firing it fully-and-forget. The request path still
  ## does not block on it -- it just stays reachable. We prune already-finished
  ## entries opportunistically so a long-lived client under heavy eviction churn
  ## does not accumulate the seq unboundedly between closes.
  var live: seq[Future[void]]
  for f in orphans[]:
    if not f.finished: live.add f
  live.add fut
  orphans[] = live

proc trackOrphan(client: Navi, fut: Future[void]) = client.orphanCloses.trackOrphan(fut)

proc closeQuietly(conn: Conn) {.async.} =
  try: await close(conn)
  except CatchableError: discard

proc reapIdle(client: Navi) =
  ## Have the connections closed that stay idle for `idleConnTimeout`. To be called for
  ## each one that is added; the task ends when there are none left. It holds the
  ## connections and not the client, which can be dropped meanwhile.
  let (pool, reaping) = (client.pool, client.reaping)
  let limit = pool.idleTimeoutMs
  if limit <= 0 or reaping[]: return
  reaping[] = true
  let (conns, orphans) = (client.conns, client.orphanCloses)
  when defined(naviHttp3):
    let (h3conns, contexts) = (client.h3conns, client.config.tls.contextStore)
  proc reap() {.async.} =
    try:
      var left = true
      while left:
        # In slices: the timer outlives a client that is dropped or closed, and on
        # asyncdispatch it keeps a `poll` loop from running out of work.
        await sleepAsync(msOf(clamp(limit div 4, 25, naviTimerSliceMs)))
        for dead in pool.reapExpired(): orphans.trackOrphan(closeQuietly(dead.transport))
        left = pool.totalIdle > 0
        for i in countdown(conns[].high, 0):
          let mux = conns[][i]
          if mux.closed: conns[].del(i)
          elif mux.idleMs >= limit: mux.retire()
          else: left = true
        when defined(naviHttp3):
          for origin in toSeq(h3conns.keys):
            let qc = h3conns[origin]
            if qc.alive and qc.idleMs < limit: left = true
            else:
              h3conns.del(origin)
              orphans.trackOrphan(retireQuietly(qc, contexts))
    except CatchableError: discard
    reaping[] = false
  spawnTask reap()

proc poolIdle(client: Navi, key: string, conn: Conn, keep: bool): bool =
  ## Hand `conn` to the pool after a clean exchange. If this returns false (the exchange
  ## does not leave it reusable, or the pool is full) the caller has to close it. Every
  ## put goes through here. `keep` is about the exchange alone: whoever gave the request up
  ## at its last moment may have shut the connection down under it, which the pool's own
  ## check (`quiet`) sees.
  result = keep and pushIdle(client.pool, key, PooledConn[Conn](transport: conn))
  if result: client.reapIdle()

include navi/private/impl_upload

type Reply = ref Response
  ## What the layers below `requestResolved` hand on. `complete` and `await` copy the value
  ## of a future, body and all, and there is a future for each layer.

proc reply(r: sink Response): Reply =
  new result
  result[] = r

proc retiring(mux: H2Mux): CancelHook =
  ## For `setOnExpiry`. Made in a proc of its own: a closure of the async proc that sends
  ## the request would hold that one's whole environment, with the request in it, which
  ## holds the closure. `--mm:arc` never frees such a cycle, nor the client in it (#673).
  proc() {.gcsafe, raises: [].} =
    {.cast(raises: []).}: mux.retire()

proc muxRequest(client: Navi, mux: H2Mux, req: Request,
                sink: BodySink,
                asyncStream: AsyncBodyProducer = nil,
                userSink: BodySink = nil, gate: SinkGate = nil): Future[Reply] {.async.} =
  # The mux delivers a streaming request's body to `sink` incrementally (decoding
  # content-encoding as it arrives), so the returned response's body is empty.
  # A non-streaming request (sink == nil) still buffers into r.body as before.
  # `asyncStream` (when set) streams the request body up, awaited chunk by chunk.
  #
  # `userSink`/`gate` (when set) are the buffered `request()` gated-sink path. The real
  # h2 mux streaming path is h2OpenDuplex + drainDownload, so route it here: read
  # headers, snapshot, then either drain to the gated sink (gate wants this response) or
  # buffer via an accumulator sink for the policy layer. `mux.readChunk` returns DECODED
  # bytes (per-stream CappedDecoder), so a buffered body is already plaintext -- mark it
  # decoded so `decodeBody` upstream does not inflate it twice.
  #
  # `maxResponseBytes` goes with the REQUEST, not the connection: a request mux is
  # shared between the client and anything that `extend`s nothing of it, and the cap
  # is live configuration the caller may change between requests (#466), so the mux
  # applies it per stream.
  req.setOnExpiry retiring(mux)
  if userSink.isNil or gate.isNil:
    # The buffered request path: `sink` is always nil here (stream() drains via the
    # handle's own h2OpenDuplex, not muxRequest), so this buffers into r.body.
    var dropped = false
    let r = await mux.request(h2HeaderList(req), req.body, req.bodyStream,
                              h2TrailerList(req), asyncStream,
                              req.settings.maxResponseBytes, req.abort,
      proc(head: H2Response): bool {.gcsafe, raises: [].} =
        dropped = gate.superseded(head.status, toResponse(head))
        dropped)
    let resp = toResponse(move r[])
    return reply(if dropped: passed(resp) else: resp)
  let up =
    if asyncStream != nil or req.bodyStream != nil:
      newUpload(req, StreamSource(producer: asyncStream, cancel: req.abort))
    else: nil
  let stream = await mux.h2OpenDuplex(req, up, req.settings.maxResponseBytes)
  let hook = onAbort(req.abort, (stop(up); mux.dropStream(stream)))
  defer: req.abort.disarmHook(hook)
  defer: stop(up)                      # the response has ended, and the request with it
  var snap = toResponse(stream.respSnapshot)
  if gate.superseded(snap.status, snap):
    stop(up)
    await mux.discardBody(stream)
    return reply(passed(snap))
  let eff = (if gate.wantsDelivery(snap.httpVersion, snap.status, snap.headers):
               userSink else: BodySink(nil))
  if not eff.isNil:
    if req.settings.wantsDecompress: snap.headers.markStreamed(snap.status, req.verb)
    try:
      await mux.drainDownload(stream, eff)  # ends the stream on an error of the sink
    except SinkStopSignal:                  # the connection stays up
      snap.bodyTruncated = true
      snap.body = ""
      return reply(move snap)
    except CatchableError as e: raiseUpload(up, e)
    snap.body = ""
    snap.trailers = initHeaders(stream.trailers)
    return reply(move snap)
  # Not the final response: buffer the body so the policy layer can decide. Accumulate
  # via a sink into a local, then attach it (already decoded) to the snapshot.
  var buf = ""
  let acc: BodySink = proc(data: string): Future[void] {.async.} =
    buf.add data
  try: await mux.drainDownload(stream, acc)
  except CatchableError as e: raiseUpload(up, e)
  snap.body = move buf
  snap.trailers = initHeaders(stream.trailers)
  if req.settings.wantsDecompress: markStreamDecoded(snap)   # (`readChunk` has decoded it)
  return reply(move snap)

proc h1OnConn(client: Navi, conn: Conn, origin: string, req: Request,
              sink: BodySink,
              asyncStream: AsyncBodyProducer = nil,
              userSink: BodySink = nil, gate: SinkGate = nil): Future[Reply] {.async.} =
  ## One http/1.1 exchange on `conn`, pooled or fresh, which goes back to the pool or is
  ## closed, on any failure too.
  ##
  ## The response is read while the body goes out: a server that has its answer may stop
  ## reading, or close, and one that comes back complete is returned whatever became of
  ## the rest of the body. Only a request that went out in full leaves the connection fit
  ## for another.
  let gated = userSink != nil and gate != nil
  let produced = asyncStream != nil or req.bodyStream != nil
  let up =
    if h1NeedsUpload(req, produced):
      newUpload(req, StreamSource(producer: asyncStream, cancel: req.abort))
    else: nil
  let side = H1Side(conn: conn, up: up, readMs: req.settings.readMs)
  var keep = false
  let hook = onAbort(req.abort, (stop(up); shutdownConn(conn)))
  try:
    var parser = await h1OpenDuplex(conn, req, up, side.readMs, sink != nil or gated)
    if gate.superseded(parser.status, parser.toResponse()):
      # Nobody waits for what is left of the request either.
      if await settle(up, discardMs): keep = h1DiscardBody(conn, parser)
      result = reply(passed(parser.toResponse()))
    elif gated:
      result = reply(h1GatedFinish(side, parser, userSink, gate, keep,
                                   req.settings.wantsDecompress,
                                   req.settings.maxResponseBytes))
    else:
      h1DrainBody(side, parser, sink, keep,
                  req.settings.wantsDecompress, req.settings.maxResponseBytes)
      result = reply(parser.takeResponse())
    if up.failure != nil: raise up.failure.again   # it shut the connection down, which a
                                             # response without a length takes for its end
    keep = await(settle(up)) and keep
  except CatchableError as e:
    stop(up)
    await closeExchange(conn, up)
    raiseUpload(up, e)
  finally:
    req.abort.disarmHook(hook)      # before the connection can serve anyone else
  if not client.poolIdle(origin, conn, keep): await closeExchange(conn, up)

proc pruneDeadMuxes(client: Navi) =
  ## Drop shared h2 connections that can no longer be reused (reader exited / GOAWAY /
  ## stream-id exhausted). A revisited origin overwrites its own entry, but an origin
  ## that dies and is never contacted again would otherwise keep its dead `H2Mux` for
  ## the client's lifetime, so a client fanning out across many h2 origins leaks one
  ## entry per dead origin (the h3conns table is already pruned this way). The sweep
  ## has no await, so it is atomic w.r.t. the event loop; a request under way on such a
  ## connection may finish, and closes it (issue #312).
  for t in client.muxTables:            # the request table AND the SSE one (#466)
    var dead: seq[string]
    for origin, mux in t:
      if not mux.canReuse:
        mux.retire()
        dead.add origin
    for origin in dead: t.del(origin)
  for i in countdown(client.conns[].high, 0):
    if client.conns[][i].closed: client.conns[].del(i)

proc closeOrphanMux(mux: H2Mux) {.async.} =
  ## Fire-and-forget close of the dedicated mux of a WebSocket. Swallows every error, so its future
  ## never fails: safe to detach off the request path (the request must not block on
  ## tearing an orphan down, but `client.close` has to wait for it), and it
  ## satisfies chronos's `asyncSpawn` no-failure contract at the spawn site.
  try: await mux.close()
  except CatchableError: discard

proc takeIdle(client: Navi, origin: string,
              http: set[HttpVersion]): (bool, PooledConn[Conn]) =
  ## A pooled http/1.1 connection for `origin`, if there is one that can be used. It is
  ## checked and should be used at once, so what else there is to close is closed off the
  ## request path: those that `http` does not allow, those that were passed
  ## over, and any others that are too old (#313).
  while true:
    result = popIdle(client.pool, origin)
    if not result[0] or protocolAllowed(http, plainHttpVersion): break
    client.trackOrphan(closeQuietly(result[1].transport))
  for dead in reapExpired(client.pool): client.trackOrphan(closeQuietly(dead.transport))

proc dropUnclaimed(client: Navi, sc: SharedConnect, origin: string) =
  ## Everyone who wanted the http/1.1 connection of `sc` has gone: pool it.
  if not sc.unclaimed: return
  sc.unclaimed = false
  if not client.poolIdle(origin, sc.conn, true):
    client.trackOrphan(closeQuietly(sc.conn))

proc runConnect(client: Navi, sc: SharedConnect, rq: Request, origin: string,
                proxy: ProxyTarget) {.async.} =
  ## The task of a `SharedConnect`: connect, start and cache the h2 connection if it is
  ## one, and store the outcome. It answers to nobody, so it never raises.
  try:
    let conn = await connect(rq.url.host, rq.url.port, rq.url.isTls,
                             client.config.tls, proxy, @["h2", "http/1.1"],
                             rq.settings.connectMs, rq.settings.readMs,
                             abort = sc.stop)
    if conn.protocol == "h2":
      let mux = await newH2Mux(conn, client.sharedConnCap,
                               client.config.wantsDecompress,
                               client.config.h2KeepAliveMs,
                               client.config.h2StreamWindow,
                               client.config.h2ConnWindow)
      mux.handOut()
      client.conns[].add mux
      client.reapIdle()
      # Installing into `muxes` must not silently orphan a DIFFERENT live mux: its
      # reader + keepalive would run until `close`. Others may
      # still have streams on it (a request that the peer refused twice comes here while
      # its siblings go on), so it closes once they are done.
      let prior = client.muxes.getOrDefault(origin, nil)
      if prior != nil and prior != mux: prior.retire()
      client.muxes[origin] = mux
      sc.mux = mux
    else:
      sc.conn = conn                 # this origin is http/1.1
      sc.unclaimed = true
  except CatchableError as e:
    sc.error = e
  except Defect as e:
    # A bug, in navi or a library. Without an outcome `openFreshConn` would connect again,
    # and again (#506).
    sc.error = newException(IOError, "navi: the connect failed: " & e.msg)
  if client.pendingMux.getOrDefault(origin, nil) == sc: client.pendingMux.del(origin)
  if sc.waiting == 0: client.dropUnclaimed(sc, origin)

proc startConnect(client: Navi, rq: Request, origin: string,
                  proxy: ProxyTarget): SharedConnect =
  result = SharedConnect(stop: newCancelToken(), waiting: 1)   # the caller, for now
  client.pendingMux[origin] = result
  result.task = client.runConnect(result, rq, origin, proxy)
  client.trackOrphan(result.task)      # `close` waits for it whoever still does
  dec result.waiting

type ConnectOutcome = tuple[conn: Conn, hasConn: bool, mux: H2Mux]

proc awaitConnect(client: Navi, sc: SharedConnect, origin: string, abort: CancelToken,
                  claim = false): Future[ConnectOutcome] {.async.} =
  ## Wait for `sc` and return its h2 connection, or raise what it failed with. If the
  ## origin speaks http/1.1 there is one connection for the first waiter with `claim`,
  ## and nothing for the others.
  inc sc.waiting
  var outcome: ConnectOutcome
  var failure: ref CatchableError
  try:
    await sharedWait(sc.task, abort)
    if sc.error != nil: failure = sc.error.share
    outcome.mux = sc.mux
    if claim and sc.unclaimed:
      sc.unclaimed = false
      outcome.conn = sc.conn
      outcome.hasConn = true
  except CatchableError as e:
    failure = e                          # this waiter gives up
  dec sc.waiting
  if sc.waiting == 0:
    if sc.task.finished: client.dropUnclaimed(sc, origin)
    else:
      # Out of the table first: a request that comes now must not join a connect that
      # is about to fail.
      if client.pendingMux.getOrDefault(origin, nil) == sc:
        client.pendingMux.del(origin)
      giveUp(sc.task, sc.stop)
  if failure != nil: raise failure
  return outcome

proc resolveReusableMux(client: Navi, origin: string,
                        req: Request): Future[H2Mux] {.async.} =
  ## Resolve a shared h2 connection to reuse for `req` to `origin`: a live cached mux, or -- when
  ## a concurrent connect is in flight -- the mux that coalescing connect yields. Returns
  ## nil when there is neither (or the pending connect turned out http/1.1), so the caller
  ## falls through to the pooled-h1 / fresh-connect steps. Awaiting `pendingMux` here (not
  ## in the caller's try) keeps a coalesced waiter off the fresh-connect path, so a burst
  ## -- including racers displaced by a keep-alive race -- still lands on ONE connection.
  if client.muxes.hasKey(origin) and client.muxes[origin].canReuse:
    result = client.muxes[origin]
    result.handOut()
    return
  if client.pendingMux.hasKey(origin):
    let mux = (await client.awaitConnect(client.pendingMux[origin], origin, req.abort)).mux
    if mux != nil and mux.canReuse: return mux
    if mux == nil: enforceProtocol(req.settings, plainHttpVersion)
    # else: that connect turned out http/1.1, or resolved dead -- fall through
  return nil

proc openFreshConn(client: Navi, rq: Request, proxyTarget: ProxyTarget, origin: string,
                   wantH2: bool): Future[tuple[conn: Conn, mux: H2Mux]] {.async.} =
  ## Open a fresh connection to `rq`'s origin, coalescing concurrent cold connects
  ## to the same new origin through one `SharedConnect` so a burst still lands on
  ## a single h2 connection. Returns (conn, mux): a non-nil `mux` is a live, cached
  ## shared h2 connection (use `mux`); a nil `mux` means the origin negotiated http/1.1
  ## (use `conn`). Raises on connect/handshake failure, and so do the requests that
  ## joined. `applyProxy` must already have run on `rq` (it is what the caller sends
  ## with), for `proxyTarget`, and `origin` must be the key for it: the config may have
  ## changed since. Shared by the buffered (transportInner) and streaming
  ## (openStreamConn) routers so the coalescing dance lives in one place.
  if not wantH2:
    let conn = await connect(rq.url.host, rq.url.port, rq.url.isTls,
                             client.config.tls, proxyTarget, @[],
                             rq.settings.connectMs, rq.settings.readMs,
                             abort = rq.abort)
    return (conn, H2Mux(nil))
  # A concurrent racer may already have a connect in flight for this origin -- e.g. N
  # waiters displaced from a reused mux by a keep-alive race in one tick, each reaching
  # here. Join it rather than opening a second connection. If it turns out http/1.1 (or
  # dead) there is nothing left to share, so then each opens its own.
  # Its opener may have had another `config.http` than `rq`.
  let takesH1 = protocolAllowed(rq.settings.http, plainHttpVersion)
  var joined = false
  while true:
    var sc = if joined: nil else: client.pendingMux.getOrDefault(origin, nil)
    let own = sc == nil
    if own: sc = client.startConnect(rq, origin, proxyTarget)
    joined = true
    let got = await client.awaitConnect(sc, origin, rq.abort, claim = takesH1)
    if got.hasConn: return (got.conn, H2Mux(nil))
    if got.mux != nil and (own or got.mux.canReuse): return (default(Conn), got.mux)
    if got.mux == nil: enforceProtocol(rq.settings, plainHttpVersion)

proc openNextConn(client: Navi, rq: Request, proxyTarget: ProxyTarget, origin: string,
                  wantH2: bool, replays: int): Future[tuple[conn: Conn, mux: H2Mux]] {.async.} =
  ## `openFreshConn`, but a first replay takes a shared connection if there is one by now:
  ## a refused stream says nothing about the others on its connection.
  if wantH2 and replays in 1 ..< maxReplays:
    let mux = await client.resolveReusableMux(origin, rq)
    if mux != nil: return (default(Conn), mux)
  return await client.openFreshConn(rq, proxyTarget, origin, wantH2)

proc transportInner(client: Navi, req: Request, proxy: ProxyTarget, sink: BodySink,
                    asyncStream: AsyncBodyProducer = nil,
                    userSink: BodySink = nil, gate: SinkGate = nil): Future[Reply] {.async.} =
  ## Multiplex over a shared h2 connection when available/negotiable; otherwise
  ## pool http/1.1. Concurrent connects to the same new origin are coalesced so a
  ## cold burst still ends up on one h2 connection. `asyncStream` (when set) is an
  ## awaited pull-based upload producer, streamed up in place of a buffered body.
  ## `userSink`/`gate` (when set) stream the FINAL response body to the caller's gated
  ## sink (the buffered `request()` sink path). `applyProxy` must have run on `req` for `proxy`.
  req.settings.enforceCleartext(req.url)
  let origin = connKey(req.url, proxy)
  let wantH2 = req.settings.wantsH2 and req.url.isTls
  client.pruneDeadMuxes()          # evict muxes that died since the last request (#312)
  var replays = 0                  # how often `req` was given another connection

  if wantH2:
    # 1. A live shared connection, or one currently being established. A reused mux
    # can be torn down by the peer at any time (idle recycle, a GOAWAY-less close), so
    # a request dispatched on it that dies BEFORE any response HEADERS is the classic
    # keep-alive race: the mux surfaces that as `KeepAliveRaceError` (see failAll), or
    # `UnprocessedError` when the mux was found dead before the request was sent (a
    # TOCTOU dead mux, or a GOAWAY while parked on a concurrency slot). Neither was
    # answered, so replay it -- a race for an idempotent/keyed method, an unprocessed
    # error for any method (the shared `replayableAfterError`). A gated body already
    # fed, or a non-rewindable streamed body, must not be re-issued, so those propagate.
    #
    # The retry does NOT jump straight to a fresh connection: a concurrent racer may
    # have already opened one (registered in `pendingMux`), so re-enter the lookup once
    # and coalesce onto it rather than each racer opening -- and orphaning -- its own
    # connection. `resolveReusableMux` (below) does the muxes/pendingMux lookup; we run
    # it at most twice (the initial dispatch, then one retry after a replayable race).
    while true:
      let mux = await client.resolveReusableMux(origin, req)
      if mux == nil: break           # no live/pending mux (or it turned out h1): fall through
      mux.applyKeepAlive(client.config.h2KeepAliveMs)   # adopt the CURRENT keepalive
                                     # interval, not the one it was opened with (#360)
      try:
        return await client.muxRequest(mux, req, sink, asyncStream, userSink, gate)
      except CatchableError as e:
        # Fall through to a fresh connection only when the error class is replayable
        # AND this request may be replayed; a gated body already fed never is. On the
        # first replayable race retry the lookup once (to coalesce onto a peer's fresh
        # connect); a second failure falls through to steps 2/3. Any other error class
        # (a post-response truncation, a cancellation) is terminal and propagates.
        if (gate != nil and gate.fed) or
           not (isReplayable(req) and replayableAfterError(req, e)): raise
        inc replays
        if replays == maxReplays: break    # stop coalescing, go fresh

  # 2. A pooled http/1.1 connection.
  var (found, pc) = client.takeIdle(origin, req.settings.http)
  if found:
    # A pooled connection adopts the CURRENT config read timeout, not the one it was
    # opened with, honoring navi's live-config contract (issue #360). The whole-request
    # deadline is enforced by the async entry's `guard`, so only `readMs` is re-armed.
    rearm(pc.transport, req.settings.readMs)
    try:
      return await client.h1OnConn(pc.transport, origin, req, sink, asyncStream,
                                   userSink, gate)
    except CatchableError as e:             # the connection was stale
      raiseCancellation(e)
      throwIfCancelled(req.abort)
      # A half-delivered gated body must never be replayed onto a fresh connection.
      if gate != nil and gate.fed: raise
      # Replay on a fresh connection only when safe (matching Go net/http; RFC 9110
      # 9.2.2), via the shared predicate: an idempotent method, a proven-unprocessed
      # error, or an Idempotency-Key-vouched keep-alive race. A non-idempotent method
      # without a key, or a post-response truncation, is not replayed; a non-rewindable
      # streamed body is never retried.
      if not (isReplayable(req) and replayableAfterError(req, e)):
        raise
      inc replays                      # fall through to a fresh connection below

  # 3. Open a fresh connection (coalescing concurrent cold h2 connects). If the server says
  # there that it did not process the request, go on as those do that joined the connect.
  while true:
    throwIfCancelled(req.abort)
    let (conn, mux) = await client.openNextConn(req, proxy, origin, wantH2, replays)
    try:
      if mux != nil:
        return await client.muxRequest(mux, req, sink, asyncStream, userSink, gate)
      return await client.h1OnConn(conn, origin, req, sink, asyncStream, userSink, gate)
    except UnprocessedError as e:
      if replays >= maxReplays or (gate != nil and gate.fed) or
         not (isReplayable(req) and replayableOnFresh(req, e)): raise
      inc replays

when defined(naviHttp3):
  proc closeOrphanQuic(qc: QuicConn) {.async.} =
    ## Fire-and-forget close of a QUIC connection displaced from `client.h3conns`
    ## (a stale slot getH3Conn overwrites) or evicted by a stream-scoped QuicError,
    ## while its reader may still be running. Swallows every error so its future
    ## never fails -- safe to detach off the request path and satisfies chronos's
    ## `asyncSpawn` no-failure contract, mirroring closeOrphanMux. Defined before
    ## getH3Conn/h3Transport so both spawn sites see it (Nim #head instantiates the
    ## async templates at the call site and will not resolve a later definition).
    try: await qc.closeConn()
    except CatchableError: discard

  proc retireH3(client: Navi, origin: string, qc: QuicConn) =
    ## Start no more requests on `qc`; those under way may finish.
    if qc.alive and client.h3conns.getOrDefault(origin, nil) == qc:
      client.h3conns.del(origin)
      client.trackOrphan(qc.retire(client.config.tls.contextStore))

  proc retiringH3(client: Navi, origin: string, qc: QuicConn): CancelHook =
    ## The h3 twin of `retiring`.
    proc() {.gcsafe, raises: [].} =
      {.cast(raises: []).}: client.retireH3(origin, qc)

  proc h3Advertised(client: Navi, url: Url): Option[AltSvcEndpoint] =
    ## Where the origin offers h3 now. A connection to where it did before is retired.
    result = client.altSvc.h3Advertised("https", url.host, url.port)
    let origin = originKey(url)
    let pooled = client.h3conns.getOrDefault(origin, nil)
    if pooled != nil and result != some(pooled.endpoint): client.retireH3(origin, pooled)

  proc recordAltSvc(client: Navi, req: Request, resp: Response) =
    ## Cache an h3 endpoint the origin advertised, so later requests can upgrade, or
    ## that it offers none any more.
    ## `recordFrom` applies the RFC 7838 2.1 gate: an advertisement carried by a
    ## cleartext response is not learned for the https origin (#434).
    let alt = resp.headers.get("alt-svc")
    if alt.len > 0:
      client.altSvc.recordFrom(req.url, alt)
    discard client.h3Advertised(req.url)

  proc getH3Conn(client: Navi, origin: string, req: Request): Future[QuicConn] {.async.} =
    ## Reuse the origin's live h3 connection, or open one and cache it. Concurrent
    ## cold connects to the same origin are coalesced through a single in-flight
    ## future (mirrors pendingMux for h2): without it, a burst of streams to a new
    ## origin each opens -- and leaks -- its own QUIC connection, since the plain
    ## open-then-recheck races (both see an empty cache and both cache a survivor).
    ##
    ## If the new connection takes no requests, all who waited for it go on over h2 or
    ## http/1.1: with a connect for each, a server that sends a GOAWAY right after every
    ## handshake would cost as many handshakes as there are requests.
    while true:
      let ep = client.h3Advertised(req.url)     # it may have changed during a wait
      if ep.isNone: raise newException(QuicError, "navi: the origin offers no HTTP/3 any more")
      let pooled = client.h3conns.getOrDefault(origin, nil)
      if pooled != nil:
        if pooled.usable:
          await pooled.settled
          if pooled.usable:
            pooled.handOut()
            return pooled
          continue
        client.retireH3(origin, pooled)
      if client.pendingH3.hasKey(origin):
        let shared = client.pendingH3[origin]
        await sharedWait(shared, req.abort)
        if shared.failed: raise (ref CatchableError)(shared.error).share
        let qc = shared.read
        if qc == nil or not qc.usable:
          raise newException(QuicError, "navi: the new HTTP/3 connection takes no requests")
        continue                       # it is in the pool
      # Register the in-flight connect synchronously (no await before this) so racing
      # callers await it instead of opening a second connection.
      let pending = newFuture[QuicConn]("navi.pendingH3")
      client.pendingH3[origin] = pending
      try:
        # RFC 7838 2.4: an alternative that fails to connect is marked broken for a
        # backoff window, so the next request goes straight to TCP instead of stalling
        # on the same dead QUIC path again (#432). Shared with the sync openers (#453).
        let qc = client.altSvc.openH3Tracked(req.url.host, req.url.port, ep.get,
          await openQuicConn(ep.get.host, ep.get.port, req.url.host, client.config.tls,
                             h3ConnectMs(req.settings.connectMs,
                                         totalMsFor(req.settings, req)), 0,
                             req.url.authority))
        qc.endpoint = ep.get
        # A dead-but-uncleaned prior conn can occupy this slot: the loop above only
        # returns a cached entry when it is `alive`, so a `not alive` one falls
        # through to here and would be silently overwritten. Its background reader may
        # still be parked (a stream-scoped failure that never tore the whole
        # connection down), holding its UDP socket + wake-pipe fds where neither the
        # next request nor client.close can ever reach them again -- the exact 9
        # never-closed H3Conns the asyncdispatch h3 chaos leak accretes. Close the
        # displaced conn off the request path (trackOrphan keeps it reachable for
        # close()), before replacing the slot.
        let prior = client.h3conns.getOrDefault(origin, nil)
        if prior != nil and prior != qc:
          client.trackOrphan(closeOrphanQuic(prior))
        qc.handOut()
        client.h3conns[origin] = qc
        client.reapIdle()
        client.pendingH3.del(origin)
        pending.complete(qc)
        return qc
      except CatchableError as e:
        client.pendingH3.del(origin)
        if not pending.finished:
          # The others who wait did not cancel anything: to them the alternative was not
          # reached, so they go on over h2 or h1.
          when declared(CancelledError):
            if e of CancelledError:
              pending.fail(newException(QuicError, "navi HTTP/3 connect was given up"))
              raise
          pending.fail(e)
        raise
      except Defect as e:              # a bug; nobody is to wait, now or later (#506)
        let failure = newException(QuicError, "navi: the HTTP/3 connect failed: " & e.msg)
        client.pendingH3.del(origin)
        if not pending.finished: pending.fail(failure)
        raise failure

  proc reportH3(client: Navi, qc: QuicConn, req: Request, since: MonoTime,
                e: ref CatchableError = nil) =
    ## Tell the Alt-Svc cache how a request on `qc` went, which began at `since`. One that
    ## was cancelled counts as timed out if it had run for half its limit: here that is
    ## all there is to see of an expired `timeouts.attempt` or `total`. (The handshake,
    ## which has a limit of its own, gets no more than the other half: `h3ConnectMs`.)
    var failed = e != nil and e.blames
    var cancelled = e != nil and req.abort.cancelled or e of RequestCancelledError
    when declared(CancelledError): cancelled = cancelled or e of CancelledError
    if cancelled:
      let limit = totalMsFor(req.settings, req)
      failed = limit > 0 and (getMonoTime() - since).inMilliseconds >= limit div 2
    if failed or e == nil:
      qc.report(client.altSvc, req.url.host, req.url.port, failed)
    if failed and not (qc.answered and qc.usable):
      # The next request may well leave h3 alone, and so not find that it is of no use.
      client.retireH3(originKey(req.url), qc)

  proc h3Transport(client: Navi, req: Request, gate: SinkGate): Future[Reply] {.async.} =
    ## Send `req` (any verb with a buffered body) over a shared HTTP/3 connection
    ## (multiplexed with concurrent requests), building a navi Response so the
    ## policy layer is reused unchanged.
    let fwd = h3HeaderList(req)
    let fwdTrl = h2TrailerList(req)
    let origin = originKey(req.url)
    let since = getMonoTime()
    let qc = await client.getH3Conn(origin, req)
    req.setOnExpiry retiringH3(client, origin, qc)
    var dropped = false
    try:
      let r = await qc.requestOnConn($req.verb, req.url.requestTarget, fwd, req.body,
                                     req.bodyStream, fwdTrl, req.abort,
                                     req.settings.readMs,
                                     max(0, req.settings.maxResponseBytes),
        proc(status: int, fields: seq[(string, string)]): bool {.gcsafe, raises: [].} =
          dropped = gate.superseded(status,
            initResponse(status, "", "HTTP/3", initHeaders(fields), ""))
          dropped)
      result = reply(initResponse(r.status, "", "HTTP/3", initHeaders(r.headers),
                                  move r.body))
      result.trailers = initHeaders(r.trailers)
      if dropped: result[] = passed(move result[])
      client.reportH3(qc, req, since)
      client.recordAltSvc(req, result[])
    except CatchableError as e:
      client.reportH3(qc, req, since, e)
      # A connection that lives on stays for the others: its server reset this one stream,
      # or takes no more streams for now. A dead one has already cleaned up after itself.
      if not qc.alive and
         client.h3conns.getOrDefault(origin, nil) == qc:
        client.h3conns.del(origin)
      raise

proc transport(client: Navi, req: Request, sink: BodySink,
               asyncStream: AsyncBodyProducer = nil,
               userSink: BodySink = nil, gate: SinkGate = nil): Future[Reply] {.async.} =
  ## The wire transport `run` calls. In a `-d:naviHttp3` build, a buffered-body
  ## request to an origin that has advertised h3 (Alt-Svc) goes over HTTP/3, with a
  ## pre-submit QUIC failure falling back to h2/h1 (a failure after the request was
  ## submitted only falls back when it is safe to re-send); `alt-svc` on h2/h1 responses is
  ## captured for later upgrades. `asyncStream` (when set) is an awaited upload
  ## producer streamed up in place of a buffered body. `userSink`/`gate` (when set)
  ## stream the FINAL response body to the caller's gated sink; the h3 leg reads it whole
  ## first (`drainBuffered`).
  var rq = req
  rq.setOnExpiry(nil)              # not that of an earlier hop
  var producer = asyncStream
  when defined(naviHttp3):
    if rq.settings.wantsH3 and rq.url.isTls and client.config.tls.h3TlsUsable and
       rq.settings.allowsH3(rq.url):
      # buffered or streamed body
      if client.altSvc.h3Endpoint("https", rq.url.host, rq.url.port).isSome:
        # The h3 request body is pulled by a synchronous C callback (h3PullThunk),
        # which cannot await, so an async producer cannot feed it incrementally. Drain
        # it into a buffered body before the h3 attempt (constant-memory piping is lost
        # only on the h3 leg; the h2/h1 fallback below still streams it, since a QUIC
        # failure means the producer was never pulled). buildRequest set
        # hasStreamedBody; a buffered body is replayable, so clear the flag for the h3
        # request. On QUIC failure we fall back with the ORIGINAL producer (rq/producer
        # here are locals; the drained buffer stays on the h3-only `h3rq`).
        var h3rq = rq
        if producer != nil:
          var buffered = ""
          while true:
            # bare closure (portable spelling): discharge chronos's gcsafe/raises here.
            var chunk: string
            {.cast(gcsafe).}:
              {.cast(raises: [CatchableError]).}:
                holdingDefects: chunk = await producer()
            if chunk.len == 0: break
            buffered.add chunk
          h3rq.body = buffered
          h3rq.hasStreamedBody = false
          producer = nil   # already drained: the fallback sends h3rq's buffered body
          rq = h3rq
        var answered = false
        try:
          result = await h3Transport(client, h3rq, gate)
          answered = true
        except CatchableError as e:
          # A QUIC failure only falls back to h2/h1 under the same discipline the
          # h1/h2 fall-through uses (#378). A bare `QuicError` is provably pre-submit
          # (never connected / stream never opened), so nothing reached the server and
          # any method may fall back. If the request was on the wire when it failed, the
          # server may have processed it and only an idempotent method may be re-sent, or
          # any if the error allows it. A streamed body narrows that further (#293): once
          # the stream is submitted the producer may have been pulled, so only a
          # replayable (buffered) body may go to h2/h1. Anything else propagates.
          if not mayLeaveH3(rq, e, isReplayable(rq)): raise
          throwIfCancelled(rq.abort)
          # fall through to h2/h1 below (rq is buffered by now)
        if answered:
          drainBuffered(result[], userSink, gate, rq.settings.wantsDecompress,
                        rq.settings.maxResponseBytes, fairYield())
          return
  # Here, ahead of the pooled, the shared and the fresh connection alike: a request on
  # a reused connection to an http proxy needs the absolute form just as much (#483).
  let proxy = resolveProxy(rq.settings, rq.url)
  rq.applyProxy(proxy)
  result = await transportInner(client, rq, proxy, sink, producer, userSink, gate)
  when defined(naviHttp3):
    client.recordAltSvc(rq, result[])

proc within(producer: AsyncBodyProducer, g: GiveUp): AsyncBodyProducer =
  ## `producer`, which fails once the request was given up (see `GiveUp`).
  if producer == nil: return nil
  proc pull(): Future[string] {.async.} =
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}:
        let chunk = producer()
        when declared(CancelledError):
          # Waited for from outside, because awaiting it directly passes a cancellation on
          # to the producer, and is none for us if that answers it with "".
          if not chunk.finished:
            try: discard await race(chunk)
            except CancelledError as e:
              await noCancel chunk.cancelAndWait()
              raise e
        result = await chunk
    g.check()
  pull

proc trip(t: CancelToken) = t.cancel()
  ## For `guardedAttempt`, where `cancel` is the name of a parameter.

proc isAttemptCap(req: Request, ms: int): bool = ms == req.settings.attemptMs
  ## Likewise: whether `ms` is `timeouts.attempt`, and not what is left of the total.

template guardedAttempt*(client, startReq, resp, attemptMs, cancel,
                         asyncStream, userSink, gate: typed) =
  ## Run one attempt of the retry loop, bounded by the per-attempt budget (issue
  ## #375). The async backends ignore `deadlineMs` at connect and enforce timeouts
  ## with a `guard`; here an INNER guard bounds just this attempt (all its redirect
  ## hops). Because it fires inside the retry loop, a per-attempt timeout surfaces as
  ## a retryable `TimeoutError`, whereas the OUTER `total` guard (which wraps the
  ## whole loop) aborts everything and stays terminal. With no per-attempt cap the
  ## attempt runs inline, exactly as before.
  mixin guard, followRedirects
  if attemptMs > 0:
    # What ends the request ends this attempt; what ends this attempt is not to touch
    # the next one.
    let ending = newAbort(attemptMs, cancel)
    let link = onAbort(startReq.abort, trip(ending))
    let givenUp = initGiveUp(attemptMs, nil)
    var tryReq = startReq
    tryReq.abort = ending
    tryReq.bodyStream = tryReq.bodyStream.within(givenUp)
    # A shared connection on which an attempt got nowhere gets no new requests: its server
    # may answer PINGs but nothing else, and every retry would end the same way (#528).
    # Those that are under way may finish, and all that come now share one new connection.
    # Not when only `timeouts.total` ran out, which may be short on purpose, nor when a
    # producer may have been what took the time.
    if startReq.isAttemptCap(attemptMs) and isReplayable(startReq): tryReq.armExpiry()
    let source = asyncStream.within(givenUp)
    if gate != nil: gate.abort = ending
    proc attemptOnce(): Future[Reply] {.async.} =
      var r: Response
      followRedirects(client, tryReq, r, source, userSink, gate):
        await fairYield()
        throwIfCancelled(tryReq.abort)
      return reply(move r)
    try:
      resp = move((await guard(attemptMs, attemptOnce(), cancel, ending))[])
    except TimeoutError:
      tryReq.expireAttempt()
      raise
    finally: startReq.abort.disarmHook(link)
    if gate != nil: gate.abort = startReq.abort    # not after a failure: see `wrapSink`
  else:
    followRedirects(client, startReq, resp, asyncStream, userSink, gate):
      await fairYield()
      throwIfCancelled(startReq.abort)

proc doRequest(client: Navi, req0: Request, givenUp: GiveUp,
               asyncStream: AsyncBodyProducer = nil,
               userSink: BodySink = nil, gate: SinkGate = nil,
               callEnds = RetryDeadline()): Future[Reply] {.async.} =
  ## `callEnds` is `timeouts.total` of a call that began before this: by middleware.
  var req = req0
  req.bodyStream = req.bodyStream.within(givenUp)     # maybe a middleware's own
  releasingDefects:
    return reply(performRequest(client, req, nil, asyncStream, userSink, gate, callEnds))

proc client*(ctx: NaviContext): Navi = ctx.clientv
  ## The client handling this request (e.g. to read `ctx.client.config`).

proc cookies*(client: Navi): seq[StoredCookie] =
  ## A read-only snapshot of the client's cookie jar, for inspection/debugging:
  ## every cookie currently stored (all origins), across the whole jar rather than
  ## the URL-scoped view a request sees. Expired-but-not-yet-pruned entries are
  ## included; `StoredCookie.expires` reveals staleness. See also `items`/`len`/`$`
  ## on `client.jar`.
  for c in client.jar: result.add c

proc runRest(ctx: NaviContext): Future[void] {.async.} =
  ## The rest of the chain, or the request.
  if ctx.idx >= ctx.chain.len:
    ctx.req.abort = ctx.abort
    if ctx.asyncStream != nil: ctx.req.hasStreamedBody = true   # also if it is another one
    ctx.req.attach ctx.exchange
    ctx.req.attach ctx.settings
    ctx.res = move((await doRequest(ctx.clientv, ctx.req, ctx.givenUp, ctx.asyncStream,
                                    ctx.userSink, ctx.gate, ctx.deadline))[])
  else:
    let at = ctx.idx
    let outer = ctx.step
    let step = newStep()
    inc ctx.idx
    ctx.step = step
    # The public NaviMiddleware type is a plain closure (portable to js), so it
    # carries no chronos raises annotation. Middleware raise at most CatchableError
    # (navi's error contract; CancelledError is one, so cancellation still flows),
    # which we assert here to satisfy chronos's strict effect tracking.
    try:
      {.cast(raises: [CatchableError]).}:
        step.pass(ctx.abort, ctx.chain[at](ctx))
    finally:
      ctx.idx = at
      ctx.step = outer

proc next*(ctx: NaviContext): Future[void] {.async.} =
  ## Run the rest of the chain: the next middleware, or -- once they are
  ## exhausted -- the request itself. The outcome lands in `ctx.res`.
  ## A middleware may call it again, to retry for one: the same rest runs once more.
  ## Not before the first call has ended, though: there is one `ctx` for all of them.
  ##
  ## Once `timeouts.total` is up or the call was cancelled it only raises, and the call ends
  ## with that error whatever the middleware does. One that asks yet again is ended.
  let step = ctx.step
  let told = step.told
  template over(): bool =      # (`abort` follows `cancel` a turn of the event loop later)
    ctx.abort.cancelled or ctx.cancel.cancelled or ctx.deadline.isSpent
  step.asking = true
  defer:
    step.asking = false
    if ctx.abort.cancelled:
      step.told = true
      step.leaveSoon()
  if step.asked: await fairYield()   # a loop around this may do so without any wait, and
  step.asked = true                  # the guard and everyone else need their turn too
  var failure: ref CatchableError
  if not over:
    try: await ctx.runRest()
    except CatchableError as e: failure = e
    if failure == nil: return
    if not over: raise failure
  # The guard has to be the first to notice.
  while not ctx.abort.cancelled: await sleepAsync(msOf(1))
  if told: {.cast(raises: [CatchableError]).}: step.refuse()
  if failure != nil: raise failure
  if ctx.deadline.isSpent: raiseTotalTimeout(ctx.settings[])
  throwIfCancelled(ctx.abort)

proc runChain(ctx: NaviContext): Future[Reply] {.async.} =
  await ctx.next()
  throwIfCancelled(ctx.abort)
  # The attempts are over. One that failed has left its own token, tripped, in the gate,
  # and a middleware may answer for it.
  if ctx.gate != nil: ctx.gate.abort = ctx.abort
  releasingDefects: deliverRest(ctx)
  return reply(ctx.res)               # a copy: a middleware may have kept `ctx`

proc wrapSink(s: GatedBodySink, gate: SinkGate): BodySink =
  ## Adapt a caller's gated sink into the internal `BodySink` the engine drains into:
  ## mark the gate as fed (so the replay guards bar a retry) before each delivery, and
  ## turn a `false` result into a `SinkStopSignal` the drain site catches and converts
  ## to a normal early stop. The engine awaits the sink, so this awaits `s`. Chronos's
  ## strict gcsafe/raises obligation on the portable `s` is discharged with a cast, as
  ## the deliverChunk path does. Nil in -> nil out.
  if s.isNil: return nil
  result = proc(data: string): Future[void] {.async.} =
    throwIfCancelled(gate.abort)
    gate.fed = true
    var keep: bool
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}:
        holdingDefects: keep = await s(data)
    if not keep:
      raise newException(SinkStopSignal, "navi: sink requested early stop")

proc wrapSink(s: BodySink, gate: SinkGate): BodySink =
  ## Adapt a caller's void sink (always continue) into the internal `BodySink`, marking
  ## the gate as fed before each delivery. Nil in -> nil out.
  if s.isNil: return nil
  result = proc(data: string): Future[void] {.async.} =
    throwIfCancelled(gate.abort)
    gate.fed = true
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}:
        holdingDefects: await s(data)

proc requestResolved(client: Navi, verb: HttpVerb, target: string,
                     headers: Headers, body: ResolvedBody,
                     form: seq[(string, string)],
                     params: seq[(string, string)],
                     cancel: CancelToken,
                     trailers: Headers,
                     asyncStream: AsyncBodyProducer = nil,
                     userSink: BodySink = nil,
                     gate: SinkGate = nil): Future[Response] {.async.} =
  ## `asyncStream` (default nil) is an awaited pull-based upload producer, threaded
  ## alongside the built `Request` because its Future type is backend-specific (it
  ## cannot be a field on the core `Request`/`ResolvedBody`). When set, `body` is the
  ## default `ResolvedBody()` (no buffered body) and the request is flagged
  ## non-replayable, mirroring a sync `bodyStream`. `userSink`/`gate` (when set) stream
  ## the FINAL response body to the caller's gated sink.
  var req = buildRequest(client.config, verb, target, headers, body,
                         form, params, trailers)
  if asyncStream != nil:
    req.hasStreamedBody = true   # non-replayable: pulled once, cannot rewind
  let givenUp = initGiveUp(client.config.totalMs, cancel)
  # Here, and not only in `doRequest`: a middleware may read the body itself.
  req.bodyStream = req.bodyStream.within(givenUp)
  let asyncStream = asyncStream.within(givenUp)
  let abort = newAbort(client.config.totalMs, cancel)
  req.abort = abort
  if gate != nil: gate.abort = abort
  if client.config.middleware.len == 0:
    let r = await guard(client.config.totalMs,
                        doRequest(client, req, givenUp, asyncStream, userSink, gate),
                        cancel, abort)
    return move(r[])
  let ctx = NaviContext(req: req, clientv: client, asyncStream: asyncStream,
                        chain: client.config.middleware, settings: req.callSettings,
                        userSink: userSink, gate: gate, abort: abort, cancel: cancel,
                        givenUp: givenUp,
                        exchange: newExchange(abort, not userSink.isNil), step: newStep(),
                        deadline: initRetryDeadline(client.config.totalMs))
  let r = await guard(client.config.totalMs, runChain(ctx), cancel, abort)
  return move(r[])

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers = initHeaders(), body: B = "",
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Future[Response] =
  ## Perform a request; configured middleware wraps the whole call. `body` is
  ## dispatched by type: a `string` is the raw body, a `JsonNode` is sent as JSON,
  ## a `Multipart` as multipart/form-data, a `BodyProducer` or closure
  ## `BodyIterator` streams a chunked upload, and any other value is serialized to
  ## JSON. `form` encodes a urlencoded body and is outranked by a typed `body`.
  ## `params` are appended to the URL query; `cancel` aborts the in-flight request.
  ## `trailers` are sent after the body (chunked on h1, a trailing HEADERS block on
  ## h2/h3). An `AsyncBodyProducer` (`proc(): Future[string]`) streams a chunked
  ## upload pulled with `await` -- one call per chunk, "" ends the body -- so
  ## producing a chunk can itself await (e.g. piping a streaming download into the
  ## upload). Like `bodyStream` it is not replayable (no retry/redirect/digest replay).
  when B is AsyncBodyProducer:
    requestResolved(client, verb, target, headers, ResolvedBody(), form, params,
                    cancel, trailers, asyncStream = body)
  else:
    requestResolved(client, verb, target, headers, toBody(body), form, params,
                    cancel, trailers)

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers = initHeaders(), body: B = "", sink: GatedBodySink,
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Future[Response] =
  ## Like `request`, but streams the FINAL response body to `sink` instead of
  ## buffering it into `res.body`. The full policy layer still runs (redirects,
  ## retries, digest, middleware, throw-on-non-2xx): only the body of the response
  ## actually surfaced to you reaches the sink; redirect/retry/digest/thrown-error
  ## bodies never do (an `HttpError` still carries its buffered body). `sink` returns
  ## `bool`: `true` keeps going, `false` stops the download early -- the request then
  ## returns normally with `res.body == ""` and `res.bodyTruncated == true`. On a full
  ## drain `res.body` is "" and any trailers are populated; HEAD/204/304 never call it.
  let gate = newSinkGate()
  when B is AsyncBodyProducer:
    requestResolved(client, verb, target, headers, ResolvedBody(), form, params,
                    cancel, trailers, body, wrapSink(sink, gate), gate)
  else:
    requestResolved(client, verb, target, headers, toBody(body), form, params,
                    cancel, trailers, nil, wrapSink(sink, gate), gate)

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers = initHeaders(), body: B = "", sink: BodySink,
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Future[Response] =
  ## Like the gated `request` overload, but `sink` is a void `BodySink` (always
  ## continue): the FINAL response body streams to it and cannot be stopped early, so
  ## `res.bodyTruncated` is never set by it.
  let gate = newSinkGate()
  when B is AsyncBodyProducer:
    requestResolved(client, verb, target, headers, ResolvedBody(), form, params,
                    cancel, trailers, body, wrapSink(sink, gate), gate)
  else:
    requestResolved(client, verb, target, headers, toBody(body), form, params,
                    cancel, trailers, nil, wrapSink(sink, gate), gate)

include navi/private/impl_stream
include navi/private/stream_verbs
include navi/private/impl_sse
include navi/private/verbs
include navi/private/impl_ws
