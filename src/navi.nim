## navi — synchronous entry point.
##
##   import navi
##   let api = newNavi()
##   let res = api.get("http://example.com")
##   echo res.status, " ", res.body
##
## For async, import `navi/asyncdispatch` or `navi/chronos` instead (exactly
## one entry module per program).

import std/[tables, options, sequtils]
import navi/private/[entryguard, streamguard, remembered]
import navi/proto/sse
import navi/core/public
import navi/core/[engine, pool, session, decompress, redirect, retry, proxy, h2glue]
import navi/core/[cookies, digest, cancel, url, sinkgate, exchange]
from navi/core/headers import contentEncoding
from navi/core/request import attach, addAuth, settings, callSettings, CallSettings
from navi/core/response import oneReadErr
import navi/proto/h1
import navi/proto/h2/conn
from navi/proto/h2/frame import dataFrameLens
import navi/proto/ws
import navi/backend/[sync, timing]
from navi/backend/lifetime import isClosed
from navi/backend/unsent import ReadLimit, waitMs, QuietStep, quietInterval
from std/monotimes import getMonoTime, MonoTime, `+`, `-`
from std/times import initDuration, inMilliseconds
from std/strutils import startsWith, find, splitLines, strip, cmpIgnoreCase,
                         contains, toLowerAscii
when defined(naviHttp3):
  import navi/core/altsvc
  import navi/backend/quic
export sse.SseEvent, sse.defaultSseMinRetryMs

claimEntry("navi")
export public

type
  NaviContext* = ref object
    ## Carried through the middleware chain. A middleware reads and mutates it,
    ## then calls `next` to run the rest of the chain (which fills `res`).
    req*: Request            ## the outgoing request; modify it before `next`
    res*: Response           ## the response; set by `next`, adjust it after
    clientv: Navi            ## the owning client (see `client`)
    cancel: CancelToken      ## caller's cancellation token, or nil
    idx: int                 ## index of the next middleware to run
    userSink: BodySink       ## wrapped gated response sink (nil for a buffered call);
                             ## forwarded to the request core once the chain is spent
    gate: SinkGate           ## the sink's delivery gate (nil for a buffered call)
    exchange: Exchange       ## for navi's own middleware
    chain: seq[NaviMiddleware]  ## `config.middleware` as it was when the call began, and
    settings: CallSettings   ## the other settings; `req` is the middleware's to replace
    deadline: RetryDeadline  ## `timeouts.total`, for all that the chain does together
    told: bool               ## a `next` of the middleware that is running has failed
                             ## because the call is over
    ended: ref CatchableError   ## what the call ends with then
  NaviMiddleware* = proc(ctx: NaviContext) {.closure.}
    ## A middleware step: read/modify `ctx.req`, call `ctx.next()` to proceed --
    ## or skip it to short-circuit -- then read/modify `ctx.res`. Run in order;
    ## index 0 is the outermost. A closure, so it can capture: write a factory
    ## `proc bearer(token: string): NaviMiddleware` that returns a step closing over
    ## `token`.

  NaviConfig* {.requiresInit.} = object of NaviConfigBase
    ## `requiresInit`, so it cannot be built with a bare/partial `NaviConfig(...)`
    ## (which would leave fields zeroed, e.g. no retries and no redirects).
    ## Build it with `initNaviConfig()`.
    middleware*: seq[NaviMiddleware]

  NaviObj = object
    config*: NaviConfig
      ## The client's live configuration. Mutate it to reconfigure between
      ## requests, e.g. `client.config.headers["authorization"] = "Bearer " & tok`;
      ## the change applies from the next request on (the request path reads these
      ## fields live). Exceptions: `tls`, `http`, and `proxy` are bound when
      ## connections are opened, so change those by building a new client (or
      ## `extend`), not in place.
    pool*: Pool[PooledConn[Conn]]
    jar*: CookieJar      ## nil: cookies are neither kept nor sent
    owner: Navi                ## non-nil only on a `sharedView`: the client this
                               ## handle borrows its connections from. A view owns
                               ## nothing, so neither `close` nor the guard below may
                               ## tear anything down through it (#466).
    idleGuard: StreamGuard     ## releases what the client holds if it is dropped; nil on
                               ## a `sharedView` (see `armIdleGuard`)
    when defined(naviHttp3):
      altSvc: AltSvcCache      ## per-origin h3 discovery cache (HTTP/3 builds)
      h3conns: TableRef[string, QuicConn]
        ## Live per-origin HTTP/3 connections, the QUIC twin of `pool`. Requests to
        ## the same origin reuse one connection (new h3 stream each) instead of
        ## paying a fresh QUIC handshake -- and, far worse, leaving the server a
        ## dead connection to time out -- per request. Unsynchronised, like `pool`:
        ## one sync client is used by one thread at a time. A `TableRef`, so a
        ## `sharedView` reaches the very same connections (#466).
  Navi* = ref NaviObj

proc closeIdle(pool: Pool[PooledConn[Conn]]) =
  ## Close every idle pooled connection, freeing each one's OpenSSL context.
  ## Shared by `close` and the destructor leak-guard; safe to call twice, since
  ## it empties the pool. Guarded so it never raises out of a destructor.
  for pc in pool.drainInPlace():
    try: pc.transport.close()
    except CatchableError: discard

when defined(naviHttp3):
  proc closeH3Conns(conns: TableRef[string, QuicConn]) =
    ## Close and forget every pooled h3 connection (each owns a UDP socket plus
    ## ngtcp2/nghttp3/OpenSSL state, and its `close` sends the peer a
    ## CONNECTION_CLOSE so the server drops its half immediately). Shared by
    ## `close` and the destructor leak-guard; safe to call twice, and never raises
    ## out of a destructor. `nil`-tolerant: the destructor can run on a `NaviObj`
    ## whose construction never reached the table (a raise inside `newNavi`, or a
    ## zeroed temporary), and a `TableRef` deref would crash there (#466, nit 6).
    if conns == nil: return
    for e in conns.mvalues:
      try: e.close()
      except CatchableError: discard
    conns.clear()

proc armIdleGuard(client: Navi) =
  ## Leak-guard: a client collected without an explicit `close` still gives back all that
  ## `close` would: its idle connections, TLS sessions and TLS contexts. A stream or a
  ## WebSocket that outlives it has its own hold on the context (see `TlsContextStore`).
  ## No-op after `close`, which remains the recommended shutdown. Not for a `sharedView`,
  ## which borrows all of it from the owner (#466).
  let pool = client.pool
  let (sessions, contexts) = (client.config.tls.sessionCache, client.config.tls.contextStore)
  when defined(naviHttp3):
    let h3conns = client.h3conns
  client.idleGuard = newStreamGuard(proc() {.gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      try:
        closeIdle(pool)
        when defined(naviHttp3): closeH3Conns(h3conns)
        releaseTls(sessions, contexts)
      except Exception: discard)

proc initNaviConfig*(): NaviConfig =
  ## The only way to build a config: `NaviConfig` requires every field. Sets the
  ## safe defaults (verify on, decompress on, 2 retries, 20 redirects); override
  ## the fields you want, then pass it to `newNavi`.
  NaviConfig(
    prefixUrl: "", headers: initHeaders(), http: defaultHttpVersions, tls: defaultTls(),
    decompress: true, throwHttpErrors: true, maxRedirects: 20,
    retry: defaultRetryPolicy(), maxResponseBytes: 0, expectContinueMs: 0,
    auth: Auth(), proxy: "", unixSocket: "",
    maxIdleConns: 0, maxIdleConnsPerHost: 0, idleConnTimeout: 0,
    h2StreamWindow: 0, h2ConnWindow: 0,
    timeouts: Timeouts(), resolvedProxy: nil, middleware: @[])

proc newNavi*(config = initNaviConfig()): Navi =
  ## Create a client. `config` supplies defaults (prefixUrl, headers, TLS,
  ## middleware, …).
  when not defined(naviHttp3):
    # H3 in `http` is a silent no-op without -d:naviHttp3 (h1/h2 only); warn once so
    # the common "I asked for h3 but never got it" misconfiguration is not silent.
    var h3BuildWarned {.global.} = false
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
                                    usableIdle[Conn]),
    jar: newCookieJar())
  when defined(naviHttp3):
    result.altSvc = newAltSvcCache()
    result.h3conns = newTable[string, QuicConn]()
  result.armIdleGuard()

proc extend*(client: Navi, config: NaviConfig): Navi =
  ## Derive a new client, layering `config` over this client's (middleware is
  ## appended). The derived client gets its own connection pool and cookie jar.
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
                                    usableIdle[Conn]),
    jar: (if client.jar == nil: nil else: newCookieJar()))
  when defined(naviHttp3):
    result.altSvc = newAltSvcCache()
    result.h3conns = newTable[string, QuicConn]()
  result.armIdleGuard()

proc sharedView(client: Navi, config: NaviConfig): Navi =
  ## A CONFIG-CARRYING VIEW of `client`: a second `Navi` handle that overrides the
  ## configuration (`config`) while sharing, by reference, every piece of connection
  ## and discovery state the owner has -- the pool, the cookie jar, the h3 connection
  ## table, the Alt-Svc cache, and (through the copied config) the TLS session cache
  ## and context store. It exists because `sse` has to run its stream with the size cap
  ## and the total timeout off and its own per-read limit, and `stream` reads those off
  ## `client.config` at call time; everything else about the stream must be the
  ## caller's (issue #466).
  ##
  ## NOT built with `newNavi`, which deliberately REPLACES `tls.sessionCache` and
  ## `tls.contextStore` on a copied config so a cloned config yields an isolated
  ## client. A view is the opposite: it must resume the owner's TLS sessions and reuse
  ## its contexts. `config` is therefore taken as given, with the owner's stores still
  ## in it -- so derive it from `client.config` and change only value fields.
  ##
  ## A view owns nothing, so it must never be `close`d: `close` would drain the owner's
  ## pool and free its TLS stores. `owner` records the relationship, both as the marker
  ## that it arms no `idleGuard` and so that a value which has to be the OWNER's (the
  ## response size cap bound into a shared connection, see `sharedConnCap`) can still be
  ## read.
  ##
  ## Unlike the async clients, this backend shares the owner's h2 connections too: a
  ## sync h2 connection lives in the pool and is checked out EXCLUSIVELY for one
  ## request at a time, and every checkout re-arms its socket read timeout from the
  ## checking-out config (`stream`/`request`/`batch`), so the view and the owner never
  ## hold conflicting bounds on it at once. The async backends, where one h2
  ## connection carries many concurrent streams under one bound, give SSE streams
  ## their own connections instead.
  result = Navi(config: config, pool: client.pool, jar: client.jar, owner: client)
  when defined(naviHttp3):
    result.altSvc = client.altSvc
    result.h3conns = client.h3conns

proc sharedConnCap(client: Navi): int =
  ## The DEFAULT response size cap to bind into a newly opened SHARED connection (a
  ## pooled h2 connection, which outlives the request that opened it). On a `sharedView` that is the OWNER's cap, never the view's: a view
  ## lowers the cap to 0 for its own per-handle decoding, and a connection it opened
  ## with 0 would go on to serve the owner's later requests with no cap at all (#466).
  ## A real client answers with its own.
  ##
  ## It is only a fallback: every request registers its own cap on its own stream
  ## (`setStreamMaxBody`, via `h2OpenDuplex`). An h3 connection has no cap of its own; a
  ## buffered request brings one (`navi_h3_submit`), and a streaming read is capped
  ## navi-side per chunk by `openStreamConn`'s `CappedDecoder`.
  if client.owner != nil: client.owner.config.maxResponseBytes
  else: client.config.maxResponseBytes

proc close*(client: Navi) =
  ## Close all idle pooled connections, freeing their TLS contexts and cached
  ## sessions. Optional but recommended when done with a client, and final: a later
  ## request that needs a new connection raises `ClientClosedError`. Without it,
  ## pooled connections are reclaimed only at process exit (and their OpenSSL contexts
  ## leak until then).
  ##
  ## The TLS session cache is closed for good too (issue #441: a connection
  ## that was checked out rather than pooled -- a live WebSocket, or an SSE stream --
  ## outlives `close` and could otherwise still insert a late TLS 1.3 ticket into a
  ## table nothing will free again). Build a new client, or `extend` this one, to go
  ## on. A live SSE stream now runs on this client's connections (#466),
  ## so close the client when you are done with its streams, not while one is running:
  ## an idle pooled connection a finished stream left behind is reaped here, and an h3
  ## connection a running one shares would be closed under it.
  closeLifetime(client.config.tls.contextStore)
  closeIdle(client.pool)
  when defined(naviHttp3): closeH3Conns(client.h3conns)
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

proc reapIdle(client: Navi) =
  ## Close what has been idle for too long, or was found not quiet or used up, whichever
  ## origin it belongs to (#313). Nothing runs between the requests of a sync client, so
  ## each begins with this.
  for dead in reapExpired(client.pool):
    try: dead.transport.close()
    except CatchableError: discard
  when defined(naviHttp3):
    let limit = client.pool.idleTimeoutMs
    for origin in toSeq(client.h3conns.keys):
      let conn = client.h3conns[origin]
      # (Busy: with a request whose body producer makes this one.)
      if not conn.busy and (limit > 0 and conn.idleMs >= limit or not conn.accepts):
        client.h3conns.del(origin)
        try: conn.close()
        except CatchableError: discard

proc takeIdle(client: Navi, key: string, http: set[HttpVersion]): (bool, PooledConn[Conn]) =
  ## A pooled connection for `key`, if there is one that can be used. One that speaks what
  ## `http` does not allow is closed.
  while true:
    result = popIdle(client.pool, key)
    if not result[0] or protocolAllowed(http,
        alpnVersion(result[1].transport.protocol)): break
    result[1].transport.close()
  client.reapIdle()

proc dial(client: Navi, req: Request, proxy: ProxyTarget, totalMs: int): Conn =
  ## A new connection for `req`, which speaks a version that `config.http` allows: a server
  ## must not get a request over another one.
  template url: Url = req.url
  let alpn = if req.settings.wantsH2 and url.isTls: @["h2", "http/1.1"] else: @[]
  result = connect(url.host, url.port, url.isTls, client.config.tls, proxy, alpn,
                   req.settings.connectMs, req.settings.readMs, totalMs)
  try: enforceProtocol(req.settings, alpnVersion(result.protocol))
  except ProtocolError:
    result.close()
    raise

when defined(naviHttp3):
  proc evictH3(client: Navi, origin: string, conn: QuicConn) =
    ## Drop `conn` from the pool (if it is still the entry for `origin`) and close it,
    ## which also sends the peer a CONNECTION_CLOSE so it releases its state at once.
    client.h3conns[].withValue(origin, e):
      if e[] == conn: client.h3conns.del(origin)
    try: conn.close()
    except CatchableError: discard

  proc liveH3Conn(client: Navi, origin: string): QuicConn =
    ## The pooled connection for `origin` when it is free and still usable, else nil
    ## (having closed and dropped an unusable one, see `alive`).
    client.h3conns[].withValue(origin, e):
      if e[].busy: return nil     # by a request whose body producer asks for this one
      if e[].alive: return e[]
      let dead = e[]
      client.h3conns.del(origin)
      try: dead.close()
      except CatchableError: discard
    nil

  proc recordAltSvc(client: Navi, req: Request, resp: Response) =
    ## Learn from `resp`, over whichever version it came, where the origin offers h3, or
    ## that it does no more, which ends a connection to where it was before. `recordFrom`
    ## ignores what did not come over TLS (#434); the cache is keyed on the https origin
    ## either way.
    let alt = resp.headers.get("alt-svc")
    if alt.len > 0: client.altSvc.recordFrom(req.url, alt)
    let origin = originKey(req.url)
    if origin in client.h3conns:
      let pooled = client.h3conns[origin]
      # (Busy: the producer of a request's body got `resp`. That request looks here as well,
      # at its end.)
      if not pooled.busy and client.altSvc.h3Advertised(
          "https", req.url.host, req.url.port) != some(pooled.endpoint):
        client.evictH3(origin, pooled)

  proc reportH3(client: Navi, conn: QuicConn, url: Url, e: ref CatchableError = nil) =
    ## Tell the Alt-Svc cache how a request on `conn` went.
    if e == nil or e.blames:
      conn.report(client.altSvc, url.host, url.port, failed = e != nil)

  proc h3Transport(client: Navi, req: Request, ep: AltSvcEndpoint,
                   gate: SinkGate): Response =
    ## Send `req` (any verb with a buffered body) over HTTP/3 to a discovered
    ## endpoint and build a navi Response, so the caller's policy layer (cookies,
    ## redirects, retries, throw-on-non-2xx) is reused unchanged. Raises
    ## `QuicError` on transport failure, which `transport` catches to fall back to
    ## h2/h1 -- or `TimeoutError` when the client's own budget (attempt/read/total)
    ## expires mid-request, which propagates like any other navi timeout (no
    ## fallback: a timed-out request must not silently burn a second budget
    ## re-running over TCP).
    let fwd = h3HeaderList(req)
    let fwdTrl = h2TrailerList(req)
    # Bound the blocking drive loop with the client's own budget: what is left of the
    # attempt (which `timeouts.total` caps too), and `timeouts.read`.
    # Without a cap the sync h3 leg has NO timeout at all -- pump waits on the ngtcp2
    # timer/socket, so a stalling or drip-feeding h3 server wedges the calling thread forever, beyond the reach of every configured timeout
    # (the h1/h2 sync path at least has socket-level read timeouts). 0 (no timeouts
    # configured) preserves the historical unbounded behavior.
    let budgetMs = totalMsFor(req.settings, req)
    let deadline = deadlineAfter(budgetMs)
    proc leftMs(): int =
      if budgetMs > 0: max(1, remainingMs(deadline)) else: 0
    let origin = originKey(req.url)
    var retried = false
    while true:
      # Reuse this origin's pooled connection, or open (and pool) a fresh one. Opening
      # raises `QuicError` before anything is submitted, so `transport` may fall back
      # to h2/h1 for any method.
      var reused = true
      var spare = false
      var conn = client.liveH3Conn(origin)
      if conn == nil:
        reused = false
        # RFC 7838 2.4: an alternative that fails to connect is marked broken, so
        # the next request goes straight to TCP instead of paying the same stalled
        # QUIC handshake again until the advertisement's `ma` expires (#432). Shared
        # with the other h3 openers (#453).
        conn = client.altSvc.openH3Tracked(req.url.host, req.url.port, ep,
          h3Open(ep.host, ep.port, sni = req.url.host,
                 tls = client.config.tls,
                 connectMs = h3ConnectMs(req.settings.connectMs, leftMs()),
                 authority = req.url.authority))
        conn.endpoint = ep
        spare = origin in client.h3conns    # (that one is busy)
        if not spare:
          client.h3conns[origin] = conn
      defer:
        if spare: conn.close()
      var dropped = false
      try:
        let r = conn.request($req.verb, req.url.requestTarget, fwd, req.body,
                             req.bodyStream, fwdTrl, deadlineMs = leftMs(),
                             readMs = req.settings.readMs,
                             maxBody = max(0, req.settings.maxResponseBytes),
                             superseded = proc(status: int,
                                 fields: seq[(string, string)]): bool {.gcsafe, raises: [].} =
          dropped = gate.superseded(status,
            initResponse(status, "", "HTTP/3", initHeaders(fields), ""))
          dropped)
        result = initResponse(r.status, "", "HTTP/3", initHeaders(r.headers), r.body)
        result.trailers = initHeaders(r.trailers)
        if dropped: result = passed(result)
        client.reportH3(conn, req.url)
        return
      except QuicError, UnprocessedError:
        let e = getCurrentException()
        # The connection state is unknown after any transport failure (a half-read
        # stream, a peer that is still sending), so drop it rather than hand it to the
        # next request. A pooled connection the peer had already reclaimed fails here
        # exactly like a live one that broke, so retry once on a fresh connection when
        # the request may be re-sent -- otherwise this pool would turn a recoverable
        # stale-connection race into a hard failure (the same discipline the h1/h2
        # pool applies to a stale keep-alive socket).
        client.reportH3(conn, req.url, (ref CatchableError)(e))
        client.evictH3(origin, conn)
        if reused and not retried and
           mayFallBackFromH3(req, e of QuicSubmittedError, e of UnprocessedError):
          retried = true
          continue
        # (Nim takes a bare `raise` for one of any `Exception` here.)
        {.cast(raises: [CatchableError]).}: raise
      except CatchableError as e:
        # TimeoutError / ResponseTooLargeError / a body-length mismatch: the stream is
        # gone but the peer may still be transmitting on it, so the connection is not
        # safe to reuse either. No retry -- these are the caller's own limits, not a
        # transport race.
        client.reportH3(conn, req.url, e)
        client.evictH3(origin, conn)
        raise

include navi/private/stream_upload
include navi/private/sync_transport

proc transport(client: Navi, req: Request, sink: BodySink,
               asyncStream: BodyProducer = nil,
               userSink: BodySink = nil, gate: SinkGate = nil): Response =
  ## Pool-based transport (one request per connection at a time). In a
  ## `-d:naviHttp3` build, a GET to an origin that has advertised h3 (Alt-Svc) is
  ## sent over HTTP/3; a pre-submit QUIC failure falls back to h2/h1, while one
  ## raised after the request was submitted only falls back when it is safe to
  ## re-send (see `mayFallBackFromH3`). The h3 endpoint is
  ## learned from the `alt-svc` header captured on prior h2/h1 responses.
  ##
  ## `asyncStream` is accepted for signature parity with the async backends' wider
  ## `run` form but is always nil here (the sync backend has no event loop). `userSink`
  ## / `gate` (when set) stream the FINAL response body to the caller's gated sink; the
  ## h3 leg reads it whole first (`drainBuffered`).
  if asyncStream != nil: discard   # accepted for parity; never set on the sync path
  var fallbackMs = 0                 # what a failed h3 attempt left of the budget
  when defined(naviHttp3):
    # Any verb may use h3, whether its body is buffered or streamed (bodyStream is
    # pulled over the h3 request stream, just like h2). The h3 body is buffered here,
    # and then handed to the gated sink.
    if req.settings.wantsH3 and req.url.isTls and client.config.tls.h3TlsUsable and
       req.settings.allowsH3(req.url):
      let ep = client.altSvc.h3Endpoint("https", req.url.host, req.url.port)
      if ep.isSome:
        let budgetMs = totalMsFor(req.settings, req)
        let deadline = deadlineAfter(budgetMs)
        client.reapIdle()
        let limits = initGiveUp(budgetMs, req.abort)
        var answered = false
        try:
          result = h3Transport(client, req, ep.get, gate)
          client.recordAltSvc(req, result)
          answered = true
        except QuicError, UnprocessedError:
          let e = getCurrentException()
          # Same fall-back discipline as the h1/h2 fall-through (#378): a bare
          # `QuicError` is provably pre-submit (nothing reached the server) and may
          # fall back for any method, while a `QuicSubmittedError` (the request was
          # already on the wire) may only be re-sent when the method is idempotent.
          # A streamed body (`bodyStream`) narrows the submitted case further (#293):
          # its producer may already have been pulled, so only a replayable (buffered)
          # body may be handed to h2/h1.
          if not mayFallBackFromH3(req, e of QuicSubmittedError,
                                   e of UnprocessedError):
            {.cast(raises: [CatchableError]).}: raise
          # fall through to the h2/h1 transport below, with what is left of the budget
          if budgetMs > 0: fallbackMs = max(1, remainingMs(deadline))
        if answered:
          drainBuffered(result, userSink, gate, req.settings.wantsDecompress,
                        req.settings.maxResponseBytes, limits.check())
          return
  result =
    if fallbackMs > 0:
      var rq = req                     # copied only here: the body may be large
      rq.deadlineMs = fallbackMs
      poolTransport(client, rq, sink, userSink, gate)
    else: poolTransport(client, req, sink, userSink, gate)
  when defined(naviHttp3): client.recordAltSvc(req, result)

proc runCore(client: Navi, req0: Request, cancel: CancelToken,
             userSink: BodySink, gate: SinkGate,
             deadline: RetryDeadline): Response =
  ## The innermost `next`: the full policy layer for one buffered request. `userSink`
  ## / `gate` (when set) stream the final response body to the caller's gated sink.
  ## `deadline` is that of the whole call, whichever `next` this is.
  var req = req0
  req.abort = cancel
  # It may be a middleware's own by now.
  req.bodyStream = req.bodyStream.within(initGiveUp(deadline.attemptBudgetMs, cancel))
  performRequest(client, req, cancel, nil, userSink, gate, deadline)

proc client*(ctx: NaviContext): Navi = ctx.clientv
  ## The client handling this request (e.g. to read `ctx.client.config`).

proc cookies*(client: Navi): seq[StoredCookie] =
  ## A read-only snapshot of the client's cookie jar, for inspection/debugging:
  ## every cookie currently stored (all origins), across the whole jar rather than
  ## the URL-scoped view a request sees. Expired-but-not-yet-pruned entries are
  ## included; `StoredCookie.expires` reveals staleness. See also `items`/`len`/`$`
  ## on `client.jar`.
  for c in client.jar: result.add c

proc runRest(ctx: NaviContext) =
  ## The rest of the chain, or the request.
  if ctx.idx >= ctx.chain.len:
    ctx.req.attach ctx.exchange
    ctx.req.attach ctx.settings
    ctx.res = runCore(ctx.clientv, ctx.req, ctx.cancel, ctx.userSink, ctx.gate,
                      ctx.deadline)
  else:
    let at = ctx.idx
    inc ctx.idx
    ctx.told = false
    try:
      # A middleware is free to have any effect, but what it raises is no `Exception`: with
      # that, no sink or body producer could make a request (they raise `CatchableError`).
      {.cast(raises: [CatchableError, CallEnded]).}: ctx.chain[at](ctx)
    except CallEnded: raise ctx.ended.again
    finally: ctx.idx = at

proc next*(ctx: NaviContext) =
  ## Run the rest of the chain: the next middleware, or -- once they are
  ## exhausted -- the request itself. The outcome lands in `ctx.res`.
  ## A middleware may call it again, to retry for one: the same rest runs once more.
  ##
  ## Once `timeouts.total` is up or the call was cancelled it only raises, and the call ends
  ## with that error whatever the middleware does. One that asks yet again is ended.
  template over(): bool =
    ctx.ended != nil or ctx.cancel.cancelled or ctx.deadline.isSpent
  let told = ctx.told
  try:
    if not over:
      try:
        ctx.runRest()
        return
      except CatchableError as e:
        if not (e of TimeoutError or e of RequestCancelledError): raise
        # (the timer of a socket can go off a little early)
        if not over and not (e of TimeoutError and ctx.deadline.remainingMs < 20): raise
        if ctx.ended == nil: ctx.ended = e
        raise
    if ctx.ended == nil:
      ctx.ended =
        if ctx.cancel.cancelled:
          newException(RequestCancelledError, "navi: request cancelled")
        else: newException(TimeoutError, "navi: request timed out after " &
                                         $ctx.settings[].totalMs & " ms")
    if told:             # (which gets no further than `runRest`)
      {.cast(raises: [CatchableError]).}: raise newException(CallEnded, "navi: the call is over")
    raise ctx.ended.again          # the middleware may be handling it
  finally: ctx.told = ctx.ended != nil

proc run(ctx: NaviContext) =
  ## The whole chain. A middleware may have caught the error that ended the call.
  try: ctx.next()
  except CatchableError:
    if ctx.ended == nil: raise
  if ctx.ended != nil: raise ctx.ended.again

proc wrapSink(s: GatedBodySink, gate: SinkGate): BodySink =
  ## Adapt a caller's gated sink into the internal `BodySink` the engine drains into:
  ## mark the gate as fed (so the replay guards bar a retry) before each delivery, and
  ## turn a `false` return into a `SinkStopSignal` the drain site catches and converts
  ## to a normal early stop. Nil in -> nil out (no sink).
  if s.isNil: return nil
  result = proc(data: string) {.closure, raises: [CatchableError].} =
    gate.fed = true
    if not s(data):
      raise newException(SinkStopSignal, "navi: sink requested early stop")

proc wrapSink(s: BodySink, gate: SinkGate): BodySink =
  ## Adapt a caller's void sink (always continue) into the internal `BodySink`, marking
  ## the gate as fed before each delivery. Nil in -> nil out.
  if s.isNil: return nil
  result = proc(data: string) {.closure, raises: [CatchableError].} =
    gate.fed = true
    s(data)

proc requestResolved(client: Navi, verb: HttpVerb, target: string,
                     headers: Headers, body: ResolvedBody,
                     form: seq[(string, string)],
                     params: seq[(string, string)],
                     cancel: CancelToken,
                     trailers: Headers,
                     userSink: BodySink = nil, gate: SinkGate = nil): Response =
  var req = buildRequest(client.config, verb, target, headers, body,
                         form, params, trailers)
  let deadline = initRetryDeadline(client.config.totalMs)
  if client.config.middleware.len == 0:
    return runCore(client, req, cancel, userSink, gate, deadline)
  # Here, and not only in `runCore`: a middleware may read the body itself.
  req.bodyStream = req.bodyStream.within(initGiveUp(client.config.totalMs, cancel))
  let ctx = NaviContext(req: req, clientv: client, cancel: cancel,
                        chain: client.config.middleware, settings: req.callSettings,
                        userSink: userSink, gate: gate, deadline: deadline,
                        exchange: newExchange(cancel, not userSink.isNil))
  ctx.run()
  deliverRest(ctx)
  ctx.res

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers = initHeaders(), body: B = "",
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Response =
  ## Perform a request and return the response. `body` is dispatched by type: a
  ## `string` is the raw body, a `JsonNode` is sent as JSON, a `Multipart` as
  ## multipart/form-data, a `BodyProducer` or closure `BodyIterator` streams a
  ## chunked upload, and any other value is serialized to JSON. `form` encodes a
  ## urlencoded body and is outranked by a typed `body`. `params` are appended to
  ## the URL query; `cancel` aborts the request. `trailers` are sent after the body
  ## (chunked on h1, a trailing HEADERS block on h2/h3). Configured middleware wraps
  ## the whole call.
  requestResolved(client, verb, target, headers, toBody(body), form, params,
                  cancel, trailers)

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers = initHeaders(), body: B = "", sink: GatedBodySink,
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Response =
  ## Like `request`, but streams the FINAL response body to `sink` instead of
  ## buffering it into `res.body`. The full policy layer still runs (redirects,
  ## retries, digest, middleware, throw-on-non-2xx): only the body of the response
  ## actually surfaced to you reaches the sink; redirect/retry/digest/thrown-error
  ## bodies never do (an `HttpError` still carries its buffered body). `sink` returns
  ## `bool`: `true` keeps going, `false` stops the download early -- the request then
  ## returns normally with `res.body == ""` and `res.bodyTruncated == true`. On a full
  ## drain `res.body` is "" and any trailers are populated; HEAD/204/304 never call it.
  let gate = newSinkGate()
  requestResolved(client, verb, target, headers, toBody(body), form, params,
                  cancel, trailers, wrapSink(sink, gate), gate)

proc request*[B](client: Navi, verb: HttpVerb, target: string,
                 headers = initHeaders(), body: B = "", sink: BodySink,
                 form: seq[(string, string)] = @[],
                 params: seq[(string, string)] = @[],
                 cancel: CancelToken = nil,
                 trailers = initHeaders()): Response =
  ## Like the gated `request` overload, but `sink` is a void `BodySink` (always
  ## continue): the FINAL response body streams to it and cannot be stopped early, so
  ## `res.bodyTruncated` is never set by it. Convenient when you always want the whole
  ## body pushed to your sink.
  let gate = newSinkGate()
  requestResolved(client, verb, target, headers, toBody(body), form, params,
                  cancel, trailers, wrapSink(sink, gate), gate)

include navi/private/stream_download
include navi/private/stream_verbs
include navi/private/sse_stream
include navi/private/verbs
include navi/private/batch
include navi/private/websocket
