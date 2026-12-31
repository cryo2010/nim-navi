## Per-client TLS session and context stores, shared by every native backend.
##
## The session cache (abbreviated resumption) and the shared SSL_CTX store live on
## `config.tls.sessionCache` / `config.tls.contextStore`; an entry mints them in
## `newNavi` and frees them in `close`. Their construction depends only on
## `openssl_ctx` and `TlsConfig`, nothing backend-specific, so the sync,
## asyncdispatch, and chronos backends `import` and re-export this instead of each
## carrying an identical copy. On a non-`-d:ssl` build the context store is only the
## client's `ClientLifetime`, and the rest is a no-op.

import ./api, ./lifetime
when defined(ssl):
  import ./openssl_ctx
when defined(naviHttp3):
  import ./quic

proc newTlsStore*(cfg: TlsConfig): RootRef =
  ## The per-client TLS session cache, or nil when resumption is off or on a
  ## non-`-d:ssl` build. The entry puts it on `config.tls.sessionCache`.
  when defined(ssl):
    if cfg.wantsResume: result = newTlsSessionCache()
  else:
    discard cfg

proc closeTlsStore*(store: RootRef) =
  ## Free the sessions held by a `newTlsStore` cache. Entries call this in `close`.
  when defined(ssl):
    if not store.isNil: close(cast[TlsSessionCache](store))
  else:
    discard store

proc prebuildTlsContexts*(cfg: TlsConfig) {.raises: [CatchableError].} =
  ## Build every shared TLS context this config can need, instead of leaving them
  ## to the first connect of each ALPN shape. Only `clearTlsSecrets` calls it: the
  ## credential has to be installed in every context before it can be wiped out of
  ## the config (issue #438). A no-op without a context store, and on a
  ## non-`-d:ssl` build. (The procs of std/net are declared to raise any `Exception`,
  ## which nobody could call from a chronos `{.async.}` proc.)
  when defined(ssl):
    if cfg.contextStore.isClosed: return     # nothing will connect any more
    try: prebuildContexts(cfg.contextStore, cfg)
    except CatchableError as e: raise e
    except Exception as e:
      raise newException(IOError, "navi: TLS context setup failed: " & e.msg)
  else:
    discard cfg

proc newTlsCtxStore*(cfg: TlsConfig): RootRef =
  ## The per-client shared TLS-context store (empty until the first TLS connect),
  ## or on a non-`-d:ssl` build just the client's `ClientLifetime`. The entry puts it on
  ## `config.tls.contextStore`.
  when defined(ssl):
    result = newTlsContextStore()
  else:
    result = ClientLifetime()

proc closeTlsCtxStore*(store: RootRef) =
  ## Free the shared contexts held by a `newTlsCtxStore`. Entries call this in
  ## `close`, after `closeIdle` has shut the pooled connections.
  when defined(ssl):
    if not store.isNil: close(cast[TlsContextStore](store))
  else:
    closeLifetime(store)

proc releaseTls*(sessions, contexts: RootRef) =
  ## Free all the TLS state of a client, once its connections are closed or left to end:
  ## each has its own hold on its context. Idempotent.
  closeTlsStore(sessions)
  closeTlsCtxStore(contexts)
  # The h3 driver caches its own SSL_CTX per policy (#454).
  when defined(naviHttp3): h3ReleaseTlsContexts(contexts)

when defined(ssl):
  proc slotFor(cfg: TlsConfig, origin: string, checks: PeerChecks): SessionSlot =
    let cache = if cfg.wantsResume: cast[TlsSessionCache](cfg.sessionCache) else: nil
    if not cache.isNil or not checks.isEmpty: result = newSlot(cache, origin, checks)

  proc resumeSlot*(cfg: TlsConfig, origin: string): SessionSlot =
    ## What a new connection to `origin` needs beside its SSL: the client's session cache,
    ## if it resumes sessions, and the pins and callback that the handshake has to apply
    ## to the server's certificate. nil if there is neither. The context itself is armed
    ## once in `obtainContext`.
    slotFor(cfg, origin, cfg.peerChecks)

  proc proxyResumeSlot*(cfg: TlsConfig, host: string, port: int): SessionSlot =
    ## `resumeSlot` for the hop to an https:// proxy, to which the pins and the callback do
    ## not apply. The key can never equal a target's "host:port", even when the proxy is
    ## also requested as an origin: a session made under the proxy's policy must not be
    ## offered where the target's applies, nor the other way round.
    slotFor(cfg, "proxy " & host & ":" & $port, PeerChecks())
