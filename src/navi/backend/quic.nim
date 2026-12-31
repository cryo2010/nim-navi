## HTTP/3 QUIC transport.
##
## Compiled ONLY in a `-d:naviHttp3` build; no default CI job enables it. It links
## ngtcp2 + nghttp3 + the OpenSSL >= 3.5 QUIC crypto binding (via pkg-config) and
## compiles the h3client.c driver: a persistent QUIC connection (`QuicConn`) that
## serves multiple blocking HTTP/3 GETs. Verified end to end by tests/interop/http3
## (a from-source toolchain image and a live Caddy h3 origin): navi completes the
## QUIC handshake, runs nghttp3/QPACK, and reads back responses.
##
## This module is the sync backend's FFI + blocking drivers (buffered `request`,
## and the `submitStream`/`awaitHeaders`/`readStreamBody` streaming reader); the
## async backends drive the same C core from quic_async/quic_chronos. Buffered and
## streamed (`bodyStream`) request bodies and incremental response reads are all
## supported; the server certificate and hostname are verified (secure by default).

when not defined(naviHttp3):
  {.error: "navi/backend/quic is a -d:naviHttp3-only module.".}

import std/[strutils, os, times, monotimes]
import ../core/altsvc
from ../core/headers import maxHeaderListBytes, wireCap
import ../core/response   # ResponseTooLargeError, raised when a body exceeds maxResponseBytes
from ../core/sinkgate import maxDiscardBytes, discardMs
from ../core/request import Request
import ../core/retry      # which failed requests may go to h2/h1
import ./api              # TlsConfig: the full TLS policy the QUIC leg honours (#419)
import ./timing           # establishMs precedence + shared timeout wording
import ./resolver
import ./happyeyeballs    # attempt stagger, which failure to keep
import ./lifetime         # a closed client opens no connection
import ./ossl_rpath       # run-time search path for this OpenSSL + the h3 stack
export altsvc.AltSvcEndpoint
export api.TlsConfig

# Link the h3 stack via pkg-config so the build follows wherever the libraries
# are installed (the interop image exposes them via PKG_CONFIG_PATH). A
# -d:naviHttp3 build requires ngtcp2, nghttp3, and OpenSSL >= 3.5 present.
{.passC: "-I\"" & parentDir(currentSourcePath()) & "\"".}   # h3client.h (the NaviH3Tls struct)
const
  h3Pkgs = "libngtcp2 libngtcp2_crypto_ossl libnghttp3 libssl libcrypto"
  h3Cflags = naviPkgConfig("--cflags " & h3Pkgs)
  h3Libs = naviPkgConfig("--libs " & h3Pkgs)
# A failed pkg-config prints advice, not flags; pasted into passC that breaks the
# C compile in the shell, far from the cause, so stop here instead.
when h3Cflags.exitCode != 0 or h3Libs.exitCode != 0:
  {.error: "-d:naviHttp3 needs ngtcp2, nghttp3 and OpenSSL >= 3.5 visible to " &
           "pkg-config (" & h3Pkgs & "); it said:\n" & h3Libs.output.}
{.passC: h3Cflags.output.}
{.passL: h3Libs.output.}
when not defined(macosx):
  # The C++ standard library, for the C++ driver. Apple's clang++ (which Nim
  # links with once a .cpp is in the build) adds libc++ itself.
  {.passL: "-lstdc++".}
# h3client.cpp is C++20 (std::span, RAII). The flag is scoped to that one file: a
# global passC reaches every generated .c file too, where gcc only notes "not
# valid for C" but clang (macOS) refuses to compile at all.
{.compile("h3client.cpp", "-std=c++20").}

const naviHttp3MinOpenSsl* = "3.5.0"
  ## Minimum OpenSSL for the QUIC crypto binding (ngtcp2_crypto_ossl).

type
  Ngtcp2Info {.importc: "ngtcp2_info", header: "ngtcp2/ngtcp2.h".} = object
    age: cint
    version_num: cint
    version_str: cstring
  Nghttp3Info {.importc: "nghttp3_info", header: "nghttp3/nghttp3.h".} = object
    age: cint
    version_num: cint
    version_str: cstring

  QuicError* = object of IOError
    ## QUIC/h3 transport failure. The engine treats a bare `QuicError` as PROVABLY
    ## pre-submit -- the connection was never established, was found closed, or the stream
    ## could not be opened -- so nothing reached the server and any method may fall back to
    ## h2/h1 for the origin.

  QuicTlsError* = object of QuicError
    ## The h3 leg was refused by TLS rather than by the network: the peer's
    ## certificate or identity was rejected, or navi's own TLS policy could not be
    ## applied to the QUIC context (an unparseable `caFile`, a client credential that
    ## will not load, an unusable cipher selection). Deliberately a `QuicError`
    ## subtype, so every `except QuicError` fallback path keeps behaving exactly as
    ## before: the engine still falls back to h2/h1 and `openH3Tracked`
    ## (core/altsvc) still marks the Alt-Svc alternative broken, which is what stops
    ## a rejected origin paying a fresh QUIC handshake on every request. What it adds
    ## is that an application (or logging middleware) can tell a verification
    ## rejection from a transport failure, and `msg` names the reason the driver
    ## recorded, including the X509 verify error text (#446). A rejection takes
    ## precedence over the network failures of the host's other addresses (#484).

  QuicSubmittedError* = object of QuicError
    ## The server reset the stream of a request before it began to answer. It may have
    ## processed the request, so only a replayable, idempotent one falls back to h2/h1
    ## (see `mayLeaveH3`). If the connection is lost instead, that is a
    ## `KeepAliveRaceError`, as on h1 and h2, and once the response has begun a plain
    ## `IOError`.

  Http3Response* = object
    status*: int
    body*: string
    headers*: seq[(string, string)]   ## response fields (lowercased names)
    trailers*: seq[(string, string)]  ## trailing fields after the body (RFC 9114 4.1)

  H3Standing* = object
    ## What a connection has shown of its endpoint, for the backoff in core/altsvc.
    answered*: bool        ## it answers requests, as last seen
    failures: int          ## of requests since the last one that was answered
    judged: bool           ## its failure to has been counted

  QuicConn* = ref object
    ## A persistent QUIC/h3 connection to one origin. Open it once and issue
    ## multiple `get` requests, then `close`. One request in flight at a time
    ## (blocking); the handle owns the UDP socket and the ngtcp2/nghttp3 state.
    handle: pointer
    busy: bool             ## in `request`, whose producer may do anything with this
    closing: bool          ## `close` came meanwhile
    readMs: int            ## streaming reads: see `limitReads`
    bounded: bool
    deadline: MonoTime
    standing: H3Standing
    endpoint*: AltSvcEndpoint   ## where it goes to, if the client looked that up
    idleSince: MonoTime         ## the end of its last `request`

proc ngtcp2_version(least: cint): ptr Ngtcp2Info
  {.importc, cdecl, header: "ngtcp2/ngtcp2.h".}
proc nghttp3_version(least: cint): ptr Nghttp3Info
  {.importc, cdecl, header: "nghttp3/nghttp3.h".}

# From h3client.cpp. navi_h3_new makes an opaque connection to one numeric address, or
# nil on failure, and does no I/O; the three openers drive its handshake. navi_h3_close
# frees it.
# Requests are issued with navi_h3_submit + the size-safe navi_h3_take_response /
# streaming read primitives below.
type H3BodyPull* = proc(env: pointer, outPtr: ptr cstring): int {.cdecl.}
  ## C-callable pull for a streamed request body: returns the next chunk's length
  ## and sets `outPtr[]` to its bytes (valid only for the call); 0 = end, < 0 = error.

type NaviH3Tls* {.importc: "NaviH3Tls", header: "h3client.h", bycopy.} = object
  ## navi's `TlsConfig` flattened for the h3 driver (see backend/h3client.h, which
  ## defines the layout both sides share). Built by `toH3Tls`; the cstrings borrow
  ## the caller's strings, so the `TlsConfig` they come from must outlive the
  ## navi_h3_new call.
  caFile* {.importc: "ca_file".}: cstring
  caBundle* {.importc: "ca_bundle".}: cstring
  pkcs12File* {.importc: "pkcs12_file".}: cstring
  certPem* {.importc: "cert_pem".}: cstring
  keyPem* {.importc: "key_pem".}: cstring
  certFile* {.importc: "cert_file".}: cstring
  keyFile* {.importc: "key_file".}: cstring
  password* {.importc: "password".}: cstring
  ciphers* {.importc: "ciphers".}: cstring
  cipherSuites* {.importc: "cipher_suites".}: cstring
  verify* {.importc: "verify".}: cint
  minVersion* {.importc: "min_version".}: cint   ## 0 unset, else 10/11/12/13
  maxVersion* {.importc: "max_version".}: cint
  handshakeTimeoutMs* {.importc: "handshake_timeout_ms".}: culonglong
    ## 0 = unset (ngtcp2's unbounded default)
  ctxOwner* {.importc: "ctx_owner".}: culonglong
    ## Identity of the owning client, for the driver's SSL_CTX cache (#454): the
    ## address of its `TlsConfig.contextStore`, or 0 for a bare config with no
    ## store. Never dereferenced on the C side.

proc navi_h3_close*(c: pointer) {.importc, cdecl.}
proc navi_h3_peer_cert_der(c: pointer, outBuf: ptr char, cap: csize_t): clong
  {.importc, cdecl.}   ## leaf DER length (writes it when it fits), -1 if there is none
proc navi_h3_peer_spki_pin(c: pointer, outBuf: ptr char, cap: csize_t): clong
  {.importc, cdecl.}   ## base64 SHA-256 of the leaf SPKI (HPKP pin form), or -1

# --- streamed request body (navi bodyStream) over h3 -------------------------
# A small env carries navi's synchronous producer across the FFI: the C data reader
# calls `h3PullThunk` to fetch each chunk. Keep the env alive (a live ref on the
# caller's stack / async frame) for the whole request -- the reader borrows it.
type H3PullEnv* = ref object
  producer*: proc(): string {.closure, raises: [CatchableError].}
  givenUp*: proc() {.closure, raises: [CatchableError].}
    ## Raises if the request was given up. Called after each pull: what a producer returns
    ## then, "" above all, is not to be taken for a part of the body, or its end.
  failure: ref CatchableError     ## what either raised; the driver resets the stream then
  current: string                 ## holds the current chunk alive across the C call

proc h3PullThunk*(env: pointer, outPtr: ptr cstring): int {.cdecl.} =
  let pe = cast[H3PullEnv](env)
  GC_ref(pe)                      # a producer may end its own request, and with it `env`
  defer: GC_unref(pe)
  {.cast(gcsafe).}:               # single-threaded stress/driver; producer touches the GC
    try:
      pe.current = pe.producer()
      pe.givenUp()
    except CatchableError as e:
      pe.failure = e
      return -1
  if pe.current.len == 0:
    outPtr[] = nil
    return 0
  outPtr[] = cast[cstring](addr pe.current[0])
  pe.current.len

type BodyFailure = object of CatchableError
  ## Never raised: the `parent` of an error that came from the request's own body producer.

proc markBodyFailure*(e: ref CatchableError) =
  ## The endpoint had no part in `e` (see `H3Standing`).
  if not (e.parent of BodyFailure): e.parent = newException(BodyFailure, "", e.parent)

proc blames*(e: ref CatchableError): bool =
  ## Whether `e`, which ended a request, is held against the endpoint.
  (e of QuicError or e of KeepAliveRaceError or e of UnprocessedError or
   e of response.TimeoutError) and
    not (e.parent of BodyFailure)

proc mayLeaveH3*(req: Request, e: ref CatchableError, replayable: bool): bool =
  ## Whether a request that ended with `e` may be sent again, on another h3 connection or
  ## over h2 or h1 (`mayFallBackFromH3`). `replayable`: its body is all still there. An
  ## error of the body's own producer says nothing about the connection, whatever its type.
  if e.parent of BodyFailure: return false
  let submitted = e of QuicSubmittedError or e of KeepAliveRaceError or
                  e of UnprocessedError
  (submitted or e of QuicError) and mayFallBackFromH3(req, submitted, e, replayable)

proc raiseFailure*(pe: H3PullEnv) =
  ## Raise what ended the request body, if anything did.
  if pe == nil or pe.failure == nil: return
  pe.failure.markBodyFailure()
  raise pe.failure

# Non-blocking step functions (exported for the asyncdispatch driver in
# quic_async.nim): create without driving the handshake, then pump send/recv/timer
# from the caller's event loop until handshake / request completion.
proc navi_h3_new*(ip, port, sni, authority: cstring, tls: ptr NaviH3Tls): pointer {.importc, cdecl.}
  ## `ip` must be numeric; `sni` is the host the certificate must prove.
proc navi_h3_fd*(c: pointer): cint {.importc, cdecl.}
  ## 0 ok, 1 the peer closed the connection gracefully, -1 a transport error.
proc navi_h3_draining*(c: pointer): cint {.importc, cdecl.}
  ## 1 once the peer has gracefully closed the connection (CONNECTION_CLOSE / draining).
proc navi_h3_accepts*(c: pointer): cint {.importc, cdecl.}
  ## 0 once the peer has closed the connection, sent a GOAWAY or must have dropped it
  ## because it was idle for too long
proc navi_h3_silent_ms*(c: pointer): uint64 {.importc, cdecl.}
proc navi_h3_last_io*(c: pointer): uint64 {.importc, cdecl.}
proc navi_h3_answered(c: pointer): cint {.importc, cdecl.}
  ## 1 once the peer has begun to answer a request
proc navi_h3_reset_waiting*(c: pointer): cint {.importc, cdecl.}
proc navi_h3_writing*(c: pointer): cint {.importc, cdecl.}
proc navi_h3_timeout_ms*(c: pointer): uint64 {.importc, cdecl.}
proc navi_h3_handle_timeout*(c: pointer): cint {.importc, cdecl.}
proc navi_h3_handshake_done*(c: pointer): cint {.importc, cdecl.}
proc navi_h3_bind*(c: pointer): cint {.importc, cdecl.}
proc navi_h3_reject_cert(c: pointer) {.importc, cdecl.}
  ## close with a certificate alert: a check on this side refused the peer
proc navi_h3_io_error(c: pointer, err: cint): cint {.importc, cdecl.}
  ## -1 if this errno from the socket means a handshake has nothing to talk to
proc navi_h3_service*(c: pointer): cint {.importc, cdecl.}
  ## feed the datagrams that have arrived and run a due timer; never waits
proc navi_h3_wait(cs: ptr pointer, n: csize_t, maxMs: cint) {.importc, cdecl.}
  ## poll `n` connections for input or a due timer
proc navi_h3_pump*(c: pointer, maxMs = high(cint)): cint {.importc, cdecl.}
  ## One blocking send/recv/timer cycle (for the sync buffered + streaming drivers),
  ## waiting for input `maxMs` at most.
proc navi_h3_enable_wake(c: pointer) {.importc, cdecl.}
  ## make `navi_h3_wake` work; to be called before the connection changes threads
proc navi_h3_submit*(c: pointer, verb, path, reqHeaders: cstring, body: ptr char,
                     bodyLen: csize_t, pull: H3BodyPull, pullEnv: pointer,
                     reqTrailers: cstring, buffered: cint,
                     maxBody, maxEncoded: culonglong): int64 {.importc, cdecl.}
  ## Returns the stream id, or -1. `buffered` = 1 for a response that is taken as a whole:
  ## no more than `maxBody` of its body is kept (0 = unlimited), or `maxEncoded` if it has a
  ## Content-Encoding. A streaming read caps
  ## its body navi-side.
proc navi_h3_stream_done*(c: pointer, sid: int64): cint {.importc, cdecl.}
proc navi_h3_stream_reset*(c: pointer, sid: int64): cint {.importc, cdecl.}
proc navi_h3_stream_rejected(c: pointer, sid: int64): cint {.importc, cdecl.}
proc navi_h3_stream_malformed(c: pointer, sid: int64): cint {.importc, cdecl.}
proc navi_h3_stream_too_large(c: pointer, sid: int64): cint {.importc, cdecl.}
  ## 1 if it ended with the promise that the server did not process the request
proc navi_h3_stream_began(c: pointer, sid: int64): cint {.importc, cdecl.}
  ## 1 once some of the response has arrived, an interim (1xx) one included
proc navi_h3_stream_moved*(c: pointer, sid: int64): uint64 {.importc, cdecl.}
  ## changes whenever something happens on the stream
proc navi_h3_in_flight*(c: pointer): cint {.importc, cdecl.}
  ## 1 while something that was sent has not been acknowledged
  ## 1 if the stream ended by reset/abort rather than a normal response.
proc navi_h3_stream_length_mismatch*(c: pointer, sid: int64): cint {.importc, cdecl.}
  ## 1 if the stream ended cleanly but its body length disagreed with Content-Length.
  ## 1 if the response body exceeded maxResponseBytes (the driver stopped buffering).

const h3BodyLengthErr* =
  "navi: response body length does not match the declared Content-Length"
proc navi_h3_take_response*(c: pointer, sid: int64, outStatus: ptr clong,
                            outBody: ptr char, outCap: csize_t, outLen: ptr csize_t,
                            outHeaders: ptr char, hdrCap: csize_t, hdrLen: ptr csize_t,
                            outTrailers: ptr char, trlCap: csize_t,
                            trlLen: ptr csize_t): cint {.importc, cdecl.}
proc navi_h3_response_trailers*(c: pointer, sid: int64, outTrailers: ptr char,
                                trlCap: csize_t, trlLen: ptr csize_t): cint
  {.importc, cdecl.}   ## response trailers (after body EOF); does not drop the stream
# Streaming read path (stream()/SSE): headers first, then body chunks as they land.
proc navi_h3_response_headers*(c: pointer, sid: int64, outStatus: ptr clong,
                               outHeaders: ptr char, hdrCap: csize_t,
                               hdrLen: ptr csize_t, outReady: ptr cint): cint
  {.importc, cdecl.}   ## outReady=1 once all headers are in (does not drop the stream)
proc navi_h3_read_body*(c: pointer, sid: int64, buf: ptr char, cap: csize_t,
                        outEof: ptr cint): int {.importc, cdecl.}
  ## bytes drained (0 + eof=0 means "nothing yet"); does not drop the stream on eof
proc navi_h3_stream_skim(c: pointer, sid: int64, most: culonglong): cint {.importc, cdecl.}
  ## Nobody wants the response body of `sid`: hold on to no more than `most` bytes of it, past
  ## which the stream counts as done. -1 if it is known to have more.
proc navi_h3_stream_free*(c: pointer, sid: int64) {.importc, cdecl.}
  ## drop a stream (after eof+reset check, or to abandon a handle)

# The peer's SETTINGS (RFC 9114 7.2.4), which the Extended CONNECT handshake gates on.
proc navi_h3_peer_settings_seen*(c: pointer): cint {.importc, cdecl.}
  ## 1 once the peer's SETTINGS frame has been received.
proc navi_h3_peer_allows_connect*(c: pointer): cint {.importc, cdecl.}
  ## 1 if that SETTINGS carried SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220); only
  ## meaningful once navi_h3_peer_settings_seen is 1.

const h3NoConnectProtocolErr* =
  "navi: server does not support WebSocket over HTTP/3 " &
  "(no SETTINGS_ENABLE_CONNECT_PROTOCOL); use an h1 WebSocket"
  ## Raised as a `ProtocolError` when the peer's SETTINGS does not enable the
  ## Extended CONNECT protocol. Word for word the h2 wording (private/websocket.nim
  ## and h2mux_common.openConnect) with the version swapped, so the diagnostic reads
  ## the same whichever transport the WebSocket was asked to use.

# WebSocket-over-h3 tunnel (RFC 9220 Extended CONNECT): open a CONNECT stream with a
# :protocol, then push outbound frames as DATA and drain inbound via navi_h3_read_body.
proc navi_h3_open_connect*(c: pointer, path, reqHeaders, protocol: cstring): int64
  {.importc, cdecl.}   ## CONNECT + :protocol stream id (send side left open), or -1
proc navi_h3_tunnel_send*(c: pointer, sid: int64, data: pointer, len: csize_t): cint
  {.importc, cdecl.}   ## queue outbound DATA + resume the stream (navi pumps after)
proc navi_h3_tunnel_progress*(c: pointer, sid: int64, queued, written: ptr uint64): cint
  {.importc, cdecl.}
  ## bytes of a tunnel queued and written so far; -1 once no more will be written
proc navi_h3_tunnel_close*(c: pointer, sid: int64): cint {.importc, cdecl.}
  ## half-close the send side (flush EOF once the outbound queue drains)
proc navi_h3_upload_open*(c: pointer, verb, path, reqHeaders: cstring): int64
  {.importc, cdecl.}   ## request stream whose body is queued by navi (left open), or -1
proc navi_h3_upload_finish*(c: pointer, sid: int64, trailers: cstring): cint
  {.importc, cdecl.}   ## end of body, then `trailers` ("" = none)
proc navi_h3_upload_pending*(c: pointer, sid: int64): int64
  {.importc, cdecl.}   ## body bytes queued or unacknowledged; -1 = nothing more is wanted
proc navi_h3_upload_sent*(c: pointer, sid: int64): cint
  {.importc, cdecl.}   ## 1 once the end of the request has been written to the wire
proc navi_h3_notify(c: pointer) {.importc, cdecl.}
  ## end a `navi_h3_await` in another thread
proc navi_h3_await(c: pointer, maxMs: cint) {.importc, cdecl.}
proc navi_h3_wake*(c: pointer) {.importc, cdecl.}
  ## interrupt navi_h3_pump's poll from another thread (flush a queued send); only
  ## touches the wake pipe, so it is safe off the pump thread
proc navi_h3_flush*(c: pointer): cint {.importc, cdecl.}
  ## flush pending outgoing packets without blocking on input (teardown)

proc ngtcp2VersionStr*(): string = $ngtcp2_version(0).version_str
proc nghttp3VersionStr*(): string = $nghttp3_version(0).version_str

const h3HandshakeDefaultMs* = 30_000
  ## Handshake bound used when neither `connectMs` nor `totalMs` is configured.
  ## Matches the QUIC idle timeout the driver advertises, so the default behaviour
  ## is unchanged; an explicit `connectMs` now genuinely bounds the handshake (#432).

proc h3VersionCode(v: TlsVersion): cint =
  ## The wire code `NaviH3Tls` uses for a `TlsVersion` (0 = unset).
  case v
  of tlsDefault: 0
  of tls10: 10
  of tls11: 11
  of tls12: 12
  of tls13: 13

proc toH3Tls*(cfg: TlsConfig, handshakeMs = 0): NaviH3Tls =
  ## Flatten navi's `TlsConfig` for the h3 driver. The result BORROWS `cfg`'s
  ## strings, so `cfg` must outlive every navi_h3_new call made with
  ## it (the driver copies what it needs during the call and nothing after). The
  ## client's context store doubles as the identity of the built SSL_CTX the driver
  ## caches for this policy (`ctxOwner`, released by `h3ReleaseTlsContexts`).
  NaviH3Tls(
    caFile: cfg.caFile.cstring, caBundle: cfg.caBundle.cstring,
    pkcs12File: cfg.pkcs12File.cstring, certPem: cfg.certPem.cstring,
    keyPem: cfg.keyPem.cstring, certFile: cfg.certFile.cstring,
    keyFile: cfg.keyFile.cstring, password: cfg.password.cstring,
    ciphers: cfg.ciphers.cstring, cipherSuites: cfg.cipherSuites.cstring,
    verify: cint(cfg.wantsVerify),
    minVersion: h3VersionCode(cfg.minVersion),
    maxVersion: h3VersionCode(cfg.maxVersion),
    handshakeTimeoutMs: culonglong(max(0, handshakeMs)),
    ctxOwner: culonglong(cast[uint](cast[pointer](cfg.contextStore))))

# --- the driver's shared SSL_CTX cache (#454) --------------------------------
# The QUIC context is built once per TLS policy and shared by every connection made
# with it, the h3 twin of the TCP backends' `obtainContext`; see the cache notes in
# h3client.cpp. These are the two entry points the Nim side drives: releasing a
# closed client's contexts, and the counters the interop probe asserts on.

proc navi_h3_ctx_release(owner: culonglong) {.importc, cdecl.}
proc navi_h3_ctx_cache_stats(builds, reuses, entries: ptr culonglong)
  {.importc, cdecl.}

proc h3ReleaseTlsContexts*(store: RootRef) =
  ## Free the QUIC SSL_CTXs the driver cached for the client owning `store`. Call
  ## it where the TCP side calls `closeTlsCtxStore`, i.e. in the client's `close`
  ## after its h3 connections have been closed; a connection that somehow outlives
  ## the call holds its own reference and keeps working. A no-op for a nil store
  ## (a bare `TlsConfig`, whose contexts the cache bounds instead).
  navi_h3_ctx_release(culonglong(cast[uint](cast[pointer](store))))

proc h3CtxCacheStats*(): tuple[builds, reuses, entries: int] =
  ## Contexts actually built, cache hits, and entries currently held, since process
  ## start. For tests and introspection (tests/interop/http3/ctxcache_test.nim).
  var b, r, e: culonglong
  navi_h3_ctx_cache_stats(addr b, addr r, addr e)
  (int(b), int(r), int(e))

# --- what the driver recorded about its last failure (#446) -------------------
# The driver writes no diagnostics of its own: every failing entry point records a
# reason and a NAVI_H3_ERR_* code (backend/h3client.h) in a thread-local slot, and the
# raise sites below put that reason into the exception message. The codes are imported
# from the header rather than duplicated here, so the two sides cannot drift.
# Declared with `header:` so the generated C uses h3client.h's prototypes rather
# than emitting its own: navi_h3_last_error returns `const char *`, which a Nim
# `cstring` prototype would redeclare as `char *` and gcc rejects as a conflict.
proc navi_h3_last_error(): cstring {.importc, cdecl, header: "h3client.h".}
proc navi_h3_last_error_code(): cint {.importc, cdecl, header: "h3client.h".}

let
  naviH3ErrTls {.importc: "NAVI_H3_ERR_TLS", header: "h3client.h".}: cint
  naviH3ErrTlsVerify {.importc: "NAVI_H3_ERR_TLS_VERIFY", header: "h3client.h".}: cint

proc h3LastError*(): string =
  ## The reason the C driver recorded for the most recent failure on this thread, or
  ## "" when it recorded none. Only meaningful immediately after a driver call that
  ## failed (every such entry point clears the slot on the way in).
  let s = navi_h3_last_error()
  if s.isNil: "" else: $s

proc h3Reason*(what: string): string =
  ## `what` with the driver's recorded reason appended, when there is one. Used for
  ## every h3 failure message so the cause is in the exception rather than nowhere.
  let reason = h3LastError()
  if reason.len > 0: what & ": " & reason else: what

proc quicFail*(what: string) {.noreturn.} =
  ## Raise the h3 failure the driver just reported: `what` names the operation and
  ## the recorded reason is appended. A TLS code (policy or verification) raises
  ## `QuicTlsError`, anything else a plain `QuicError` -- both pre-submit, so the
  ## engine's fallback classification is unchanged.
  let msg = h3Reason(what)
  let code = navi_h3_last_error_code()
  if code == naviH3ErrTls or code == naviH3ErrTlsVerify:
    let e = newException(QuicTlsError, msg)
    if code == naviH3ErrTlsVerify: e.markCertRejection()
    raise e
  raise newException(QuicError, msg)

proc isH3EndpointFailure*(e: ref CatchableError): bool =
  ## Whether opening a connection failed because of the endpoint, so that dialling it
  ## again soon is pointless: any `QuicError`, and a certificate refused by an SPKI pin
  ## or the verify callback. Not a cancellation, nor a mistake in the caller's config.
  e of QuicError or e.isCertRejection

proc h3TlsFail(msg: string) {.noreturn, raises: [ValueError].} =
  ## Same exception and wording as the TCP backends' `fail` (backend/openssl_ctx),
  ## so a pin or callback rejection looks identical whichever leg hit it -- and, not
  ## being a `QuicError`, is never mistaken for a transport hiccup worth retrying
  ## over h2/h1.
  raise newException(ValueError, "navi: " & msg)

proc h3PeerSpkiPin*(handle: pointer): string =
  ## Base64 SHA-256 of the QUIC peer leaf's SubjectPublicKeyInfo (HPKP pin form),
  ## or "" when the peer presented no usable certificate.
  var buf = newString(128)             # a SHA-256 pin is 44 bytes + NUL
  let n = navi_h3_peer_spki_pin(handle, cast[ptr char](addr buf[0]), csize_t(buf.len))
  if n <= 0: return ""
  buf.setLen(n)
  buf

proc h3PeerCertDer*(handle: pointer): string =
  ## The QUIC peer leaf certificate in DER form, or "" when there is none.
  let need = navi_h3_peer_cert_der(handle, nil, 0)
  if need <= 0: return ""
  result = newString(need)
  if navi_h3_peer_cert_der(handle, cast[ptr char](addr result[0]),
                           csize_t(result.len)) != need:
    return ""

proc h3PostHandshakeVerify*(handle: pointer, host: string, cfg: TlsConfig)
    {.raises: [ValueError, CatchableError].} =
  ## SPKI pinning and the user's verify callback on the QUIC peer leaf -- the h3
  ## twin of `openssl_ctx.postHandshakeVerify`, which cannot run here because the
  ## QUIC `SSL` lives behind the C driver. Both checks run even when `verify` is
  ## off, so an app that replaces verification entirely is still honoured on h3
  ## (#419). Called by every opener before the connection is handed out or pooled;
  ## a no-op when neither is configured. Raises `ValueError` on rejection.
  ## A rejection also makes `navi_h3_close` tell the peer that its certificate was
  ## refused, and is marked so that another address's failure cannot hide it (#484).
  if cfg.pinnedKeys.len == 0 and cfg.verifyCallback == nil: return
  try:
    if cfg.pinnedKeys.len > 0:
      let pin = h3PeerSpkiPin(handle)
      if pin.len == 0 or pin notin cfg.pinnedKeys:
        h3TlsFail("certificate public key does not match any pin for " & host)
    if cfg.verifyCallback != nil:
      let der = h3PeerCertDer(handle)
      if der.len == 0: h3TlsFail("server presented no certificate")
      if not cfg.verifyCallback.accepts(der):
        h3TlsFail("the verify callback rejected the certificate for " & host)
  except CatchableError as e:
    navi_h3_reject_cert(handle)
    e.markCertRejection()
    raise

# --- connecting: one attempt per address, staggered (#484) --------------------
# connect() on a UDP socket succeeds whether or not anything answers, so an address is
# only known to work once a QUIC handshake has completed on it. The host's addresses are
# therefore raced the way Happy Eyeballs races TCP connects (RFC 8305), with the whole
# handshake and the certificate check as the attempt: the first starts at once, the next
# after `heAttemptDelayMs` or as soon as nothing is in flight, and all of them share one
# deadline. So a dead address costs the others 250 ms, not a share of the budget, and a
# slow one still has all of the budget. Every attempt has its own socket, SSL and ngtcp2
# state; the first to be verified is the connection and the rest are closed.
#
# `H3Dial` holds what the three backends decide the same way. Each drives the attempts
# with its own I/O.

const
  h3RejectGraceMs* = 2_000
    ## How long the last attempts get once an address has presented a certificate navi
    ## refused and there is no other address to start on. Silence is how a dead address
    ## looks to QUIC, so without this the rejection would be reported only when the
    ## whole budget is spent. Long enough for a slow address to win even if it loses a
    ## datagram, which QUIC repeats after one second.

type H3Dial* = ref object
  ## A ref: attempts that are already running must see what the others found out.
  ips: seq[string]
  next: int                       ## index of the next address to try
  lastStart, deadline: MonoTime
  budgetMs: int
  failure: ref CatchableError     ## what to raise if every address fails
  rejectedAt: MonoTime            ## when `failure` became a certificate rejection
  store: RootRef                  ## the client's: nothing starts once it is closed

proc initH3Dial*(ips: seq[string], connectMs, totalMs: int, tls: TlsConfig): H3Dial =
  ## The handshakes to `ips`, or the first `heMaxAddresses` of them, are bounded by
  ## `connectMs`, else `totalMs`, else `h3HandshakeDefaultMs`, all of them together.
  let budgetMs = establishMs(connectMs, totalMs, h3HandshakeDefaultMs)
  H3Dial(ips: ips[0 ..< min(ips.len, heMaxAddresses)], budgetMs: budgetMs,
         deadline: deadlineAfter(budgetMs), store: tls.contextStore)

proc endsAt(d: H3Dial): MonoTime =
  ## When the attempts in flight have to give up (see `h3RejectGraceMs`).
  result = d.deadline
  if d.failure.isCertRejection and d.next >= d.ips.len:
    result = min(result, max(d.rejectedAt, d.lastStart) +
                         initDuration(milliseconds = h3RejectGraceMs))

proc expired*(d: H3Dial): bool = getMonoTime() >= d.endsAt

proc timeoutError*(d: H3Dial): ref QuicError =
  newException(QuicError, connectTimeoutMsg(d.budgetMs))

proc staggerMs(d: H3Dial): int =
  max(0, heAttemptDelayMs - int((getMonoTime() - d.lastStart).inMilliseconds))

proc canStart*(d: H3Dial): bool =
  ## Whether there is another address to try and time to try it. The first is always
  ## tried, so that there is a failure to report.
  d.next < d.ips.len and (d.next == 0 or not d.expired)

proc takeNext(d: H3Dial, inFlight: int): string =
  ## The address to start an attempt on now, or "" when none is due.
  if not d.canStart or (inFlight > 0 and d.staggerMs > 0): return ""
  result = d.ips[d.next]
  inc d.next
  d.lastStart = getMonoTime()

proc waitMs*(d: H3Dial): int =
  ## How long to wait for the attempts in flight before looking again.
  result = clamp(remainingMs(d.endsAt), 0, h3HandshakeDefaultMs)
  if d.canStart: result = min(result, d.staggerMs)

proc lookUpMs*(d: H3Dial): int =
  ## What the lookup may take. Rounded up, so that the dial has expired once that is over.
  max(0, remainingMs(d.deadline)) + 1

proc resolved*(d: H3Dial, host: string, found: Found) =
  ## Record what the lookup of `host` brought, which counts against the budget. A failure
  ## is not raised here, but by `giveUp`.
  d.ips = found.ips
  if found.why.len > 0:
    d.failure =
      if d.expired: d.timeoutError()
      else: newException(QuicError,
        "navi HTTP/3: could not resolve " & host & ": " & found.why)

proc failed*(d: H3Dial, e: ref CatchableError) =
  ## Record that one address failed. A certificate rejection is kept over a network
  ## failure, including a timeout: silence is how a dead address looks to QUIC, so
  ## letting it win would report an interception as an outage.
  let known = d.failure.isCertRejection
  d.failure.keepFailure(e)
  if not known and d.failure.isCertRejection: d.rejectedAt = getMonoTime()

proc giveUp*(d: H3Dial) {.noreturn.} =
  ## Raise the failure that explains why no address worked.
  if d.failure.isNil:
    raise newException(QuicError, "navi HTTP/3: no address to connect to")
  raise d.failure

proc h3Start(d: H3Dial, ip: string, port: int, name, authority: string,
             tls: TlsConfig): pointer =
  let auth =
    if authority.len > 0: authority
    elif ':' in name and not name.startsWith("["): "[" & name & "]:" & $port
    else: name & ":" & $port
  let sni = name.tlsName
  tls.refuseNul()
  var t = toH3Tls(tls, max(1, remainingMs(d.deadline)))
  result = navi_h3_new(ip.cstring, ($port).cstring, sni.cstring, auth.cstring, addr t)
  if result == nil:
    quicFail("navi HTTP/3 connect to " & name & " at " & ip & " port " & $port & " failed")

proc startNext*(d: H3Dial, inFlight, port: int, name, authority: string,
                tls: TlsConfig): pointer =
  ## Create the connection for the next attempt, without any I/O; nil if none is due or
  ## it could not be created, which is recorded. `authority` "" means `name` on `port`,
  ## which is right only when the origin itself is dialled there.
  ##
  ## Raises `ClientClosedError` once the client is closed. This is the only way to a new
  ## connection, and so to the driver's cache of TLS contexts: nothing is added to it
  ## after `h3ReleaseTlsContexts`, under an address that a later client may have.
  ##
  ## Catches here rather than in the async openers: an `except` in a Nim async proc
  ## leaks the exception (as of 2.2.10). They use `finally` for the same reason.
  requireOpen(d.store)
  let ip = d.takeNext(inFlight)
  if ip.len > 0:
    try: result = d.h3Start(ip, port, name, authority, tls)
    except CatchableError as e: d.failed(e)

proc h3Finish*(handle: pointer, name: string, tls: TlsConfig) =
  ## The certificate and ALPN checks on a completed handshake, then the h3 session.
  ## Must run before anything more is sent: the client's last handshake flight, with any
  ## client certificate in it, is still unsent here, and so is every request.
  if navi_h3_bind(handle) != 0:
    quicFail("navi HTTP/3 connect to " & name & " failed")
  h3PostHandshakeVerify(handle, name, tls)
  requireOpen(tls.contextStore)       # the verify callback may have closed the client
  if navi_h3_draining(handle) != 0:
    raise newException(QuicError, "navi HTTP/3: the peer closed the new connection")

proc h3Refusal*(handle: pointer, name: string, tls: TlsConfig): ref CatchableError =
  ## `h3Finish` for the async openers: its failure as a value, nil if there is none.
  ## Raising it inside an async proc would leak memory (see `startNext`).
  try: h3Finish(handle, name, tls)
  except CatchableError as e: result = e

proc h3Advance(handle: pointer, dial: H3Dial, name: string, tls: TlsConfig): bool =
  ## One non-blocking step of an attempt's handshake: true once the peer is verified.
  ## Raises if the attempt failed.
  if navi_h3_service(handle) != 0: quicFail("navi HTTP/3 handshake failed")
  if navi_h3_handshake_done(handle) != 0:
    h3Finish(handle, name, tls)       # before the flush below, which would send more
    return true
  if navi_h3_draining(handle) != 0:
    raise newException(QuicError,
      "navi HTTP/3: the peer closed the connection during the handshake")
  if dial.expired: raise dial.timeoutError()
  if navi_h3_flush(handle) != 0: quicFail("navi HTTP/3 handshake failed")

proc h3Connect(dial: H3Dial, port: int, name, authority: string,
               tls: TlsConfig): pointer =
  ## Blocking: race the addresses of `dial` and return the verified connection, or raise.
  var live: seq[pointer]              # attempts in flight, owned here
  try:
    while true:
      let started = dial.startNext(live.len, port, name, authority, tls)
      if started != nil: live.add started
      var i = 0
      while i < live.len:
        let h = live[i]
        try:
          if h3Advance(h, dial, name, tls):
            live.delete(i)            # the caller's now; the others are closed below
            return h
          inc i
        except CatchableError as e:
          dial.failed(e)
          live.delete(i)
          navi_h3_close(h)
      if live.len > 0:
        navi_h3_wait(addr live[0], csize_t(live.len), cint(dial.waitMs))
      elif not dial.canStart: dial.giveUp()
  finally:
    for h in live: navi_h3_close(h)

proc h3ConnectTo(host: string, dial: H3Dial, port: int, name, authority: string,
                 tls: TlsConfig): pointer =
  ## `h3Connect` for a `dial` without addresses yet: those of `host`.
  requireOpen(tls.contextStore)
  dial.resolved(host, lookUp(host, dial.lookUpMs))
  h3Connect(dial, port, name, authority, tls)

proc h3OpenAcross*(ips: seq[string], port: int, sni: string, tls = TlsConfig(),
                   connectMs = 0, totalMs = 0, authority = ""): QuicConn =
  ## `h3Open` to a host already resolved to the numeric addresses `ips`. Exported for
  ## the interop tests; navi reaches it through `h3Open`.
  # Connected before the constructor: Nim leaks the object it has begun if a field raises.
  let h = h3Connect(initH3Dial(ips, connectMs, totalMs, tls), port, sni, authority, tls)
  QuicConn(handle: h)

proc h3Open*(host: string, port: int, sni = "", tls = TlsConfig(),
             connectMs = 0, totalMs = 0, authority = ""): QuicConn =
  ## Open a persistent HTTP/3 connection and complete the handshake. `sni`
  ## defaults to `host`. `tls` is navi's full TLS policy and is honoured here as it
  ## is on the TCP backends: the chain and hostname are verified unless `verify` is
  ## off, `caFile`/`caBundle` extend the trust store, any configured client
  ## credential is presented for mTLS, the cipher bounds are applied, and
  ## `pinnedKeys`/`verifyCallback` are checked on the peer leaf before the
  ## connection is usable. `authority` is the origin's, for requests; pass it when
  ## `host`/`port` are an Alt-Svc alternative.
  ##
  ## Every address of `host` is tried (`H3Dial`) within one budget: `connectMs`, else
  ## `totalMs`, else `h3HandshakeDefaultMs`. Raises `QuicError` on a connect
  ## failure -- `QuicTlsError`, carrying the driver's reason, when TLS was what
  ## refused it (#446) -- `ValueError` on a pin / callback rejection, and
  ## `ClientClosedError` once the client that `tls` belongs to is closed.
  let h = h3ConnectTo(host, initH3Dial(@[], connectMs, totalMs, tls), port,
                      (if sni.len > 0: sni else: host), authority, tls)
  QuicConn(handle: h)

proc accepts*(c: QuicConn): bool =
  ## Whether the connection takes requests, going by what has been read from it so far.
  c.handle != nil and navi_h3_accepts(c.handle) != 0

proc alive*(c: QuicConn): bool =
  ## Whether the connection is still usable: the handle is open, and among what has
  ## arrived since the last request there was no error, CONNECTION_CLOSE or GOAWAY. The
  ## sync backend runs no background pump, so this takes that in, and answers it; it never
  ## waits, so a pool can call it before handing the connection to the next request. One
  ## that has been idle for as long as the peer allows, or nearly, is over as well. Of any
  ## other that the peer dropped silently it cannot know: callers re-open on the
  ## `QuicError` that the next request then gets.
  c.accepts and navi_h3_service(c.handle) == 0 and c.accepts and navi_h3_flush(c.handle) == 0

# A handshake does not show that an endpoint works: there may be nothing behind it, or a
# path that drops larger packets. So the callers report how each request went.

proc look*(s: var H3Standing, handle: pointer) =
  ## To be called before `handle` is closed, too. A connection that has answered can lose a
  ## request to a reset or a timeout, but one that then answers nothing works no more.
  if handle != nil and navi_h3_answered(handle) != 0: s.answered = s.failures < 3

proc report*(s: var H3Standing, handle: pointer, cache: AltSvcCache, host: string,
             port: int, endpoint: AltSvcEndpoint, failed: bool) =
  ## A request to the origin `host` and `port` was answered, or `failed` because of the
  ## `endpoint` that it went to. All that fail with one connection count once.
  s.failures = if failed: s.failures + 1 else: 0
  s.look(handle)
  if not failed: cache.markWorking("https", host, port, endpoint)
  elif not (s.answered or s.judged):
    s.judged = true
    cache.markUnanswered("https", host, port, endpoint)

proc report*(c: QuicConn, cache: AltSvcCache, host: string, port: int, failed: bool) =
  c.standing.report(c.handle, cache, host, port, c.endpoint, failed)

type H3Leftover* = object
  ## Frees the driver of a dead connection whose last reader was dropped, not finished.
  c*: pointer

proc `=copy`(a: var H3Leftover, b: H3Leftover) {.error.}
proc `=destroy`(x: var H3Leftover) =
  if x.c != nil: navi_h3_close(x.c)

type H3ReadLimit* = object
  ## `timeouts.read` of one stream on the async clients, whose reader looks after it
  ## (`checkReads`): a timer for every read would outlive it on both event loops.
  ms*: int
  waiting*: bool          ## somebody waits for the response
  held*: bool             ## for the producer of the request body, not for the server
  expired*: bool
  since*: MonoTime        ## the start of the wait, or the last sign of life
  moved*: uint64          ## `navi_h3_stream_moved` at that time

proc rejectedError*(): ref UnprocessedError =
  newException(UnprocessedError, "navi: http/3 request not processed: the server refused it")

proc submittedError*(c: pointer, sid: int64, why: string,
                     connection = false): ref CatchableError =
  ## For a request that was submitted on `sid`, which must still exist, and broke off
  ## together with the `connection` or alone. It may be sent again in some cases (see
  ## `mayLeaveH3`), but no more once the response has begun, as over h1 and h2.
  if c != nil and navi_h3_stream_began(c, sid) != 0:
    newException(IOError, why & ", after the response had begun")
  elif connection: newException(KeepAliveRaceError, why)
  else: newException(QuicSubmittedError, why)

proc checkFields(c: pointer, sid: int64) =
  ## Raise if a header or trailer section of the response was too large.
  if navi_h3_stream_too_large(c, sid) == 2:
    raise newException(HeaderTooLargeError,
      "navi: h3 header section exceeds maxHeaderListBytes (" & $maxHeaderListBytes &
      " bytes), or one field of it those of nghttp3 (256 bytes for a name, 64 KiB for a value)")

proc checkEnd*(c: pointer, sid: int64, what: string) =
  ## Raise if the stream `sid`, which is over, did not bring a whole response.
  if navi_h3_stream_rejected(c, sid) != 0: raise rejectedError()
  if navi_h3_stream_malformed(c, sid) != 0:
    raise newException(IOError, "navi: malformed http/3 response")
  checkFields(c, sid)
  if navi_h3_stream_reset(c, sid) != 0:
    raise submittedError(c, sid, "navi: http/3 " & what & " was reset")
  if navi_h3_stream_too_large(c, sid) != 0:
    raise newException(ResponseTooLargeError, "navi: response exceeded maxResponseBytes")
  if navi_h3_stream_length_mismatch(c, sid) != 0:
    raise newException(IOError, h3BodyLengthErr)

type ControlBacklog* = object
  ## The pings and pongs of a WebSocket tunnel that no send waited for. `receive` answers
  ## pings, and has to go on reading while the peer has no room for the pongs, but not
  ## without end.
  bytes, last: int64        ## their size, and where in the tunnel the last one ends

proc admits*(b: var ControlBacklog, size: int, goal, written: int64): bool =
  ## Whether a control frame of `size` bytes that ends at `goal` need not be waited for,
  ## as at most 64 KiB of them are unwritten, itself included.
  if written >= b.last: b.bytes = 0
  b.bytes += size
  b.last = goal
  b.bytes <= 64 * 1024

const tunnelClosedErr* = "navi: http/3 WebSocket tunnel closed"

const h3UploadWindow* = 1024 * 1024
  ## Body bytes a duplex upload (`stream()` with a body) keeps in the driver, queued or
  ## in flight, before it asks its producer for more. Acknowledgements make room, so it
  ## is also the most one stream uploads per round trip.

proc encodeH3Fields*(fields: openArray[(string, string)]): string =
  ## Serialize name/value pairs to the "name\nvalue\n..." wire form the C driver reads
  ## (request headers and request trailers). "" when there are none. `\n` is the field
  ## delimiter, so a name/value must not contain one; the engine's `validateRequest`
  ## (engine.nim), and `checkHandshake` for a WebSocket, rejects CR/LF/NUL in every
  ## header/trailer before this runs, which is what keeps this format unambiguous. Do
  ## not weaken that invariant (#279).
  for (k, v) in fields:
    result.add k; result.add '\n'; result.add v; result.add '\n'

proc parseH3Fields*(buf: string): seq[(string, string)] =
  ## Parse the "name\nvalue\n..." form the C driver returns (response headers and
  ## response trailers) back into pairs.
  let parts = buf.split('\n')
  var i = 0
  while i + 1 < parts.len:
    result.add((parts[i], parts[i + 1]))
    i += 2

proc close*(c: QuicConn) =
  ## Close the connection and release its socket and library state, at the end of the
  ## request if one is under way. Idempotent.
  if c.busy: c.closing = true
  elif c.handle != nil:
    c.standing.look(c.handle)
    navi_h3_close(c.handle)
    c.handle = nil

proc busy*(c: QuicConn): bool = c.busy
  ## Whether a request is under way, as its body producer sees it.
proc idleMs*(c: QuicConn): int = int((getMonoTime() - c.idleSince).inMilliseconds)

proc sendResets(c: QuicConn) =
  ## Send the reset of a stream that was let go. There is no background task to do it, and
  ## the server would wait for the rest of the request until the next one. An error shows
  ## when the connection is used again.
  if navi_h3_reset_waiting(c.handle) != 0: discard navi_h3_flush(c.handle)

proc freeStream*(c: QuicConn, sid: int64) =
  ## Drop `sid`, which resets it (STOP_SENDING + RESET_STREAM) if it is not over.
  if c.handle == nil: return
  navi_h3_stream_free(c.handle, sid)
  c.sendResets()

type Superseded* = proc(status: int, headers: seq[(string, string)]): bool {.closure, gcsafe,
                                                                             raises: [].}
  ## Whether nobody will want the body of the response with this status and these headers.

proc responseHead*(c: pointer, sid: int64, head: var Http3Response): bool =
  ## Whether the status and headers of `sid` are in: then they are in `head`.
  var status: clong
  var len: csize_t
  var ready: cint
  var buf = newString(4 * 1024)
  while true:
    if navi_h3_response_headers(c, sid, addr status, cast[ptr char](addr buf[0]),
                                csize_t(buf.len), addr len, addr ready) != 0 or
       ready == 0: return false
    if int(len) <= buf.len: break
    buf = newString(int(len))
  buf.setLen(int(len))
  head = Http3Response(status: int(status), headers: parseH3Fields(buf))
  true

proc skim*(c: pointer, sid: int64): bool =
  ## Nobody wants the body of this response any more. Whether it is worth waiting for the
  ## end of the stream all the same, for `discardMs` at most, which spares the peer a reset.
  ## Not if the request is not all out.
  navi_h3_upload_sent(c, sid) != 0 and
    navi_h3_stream_skim(c, sid, culonglong(maxDiscardBytes)) == 0

proc givenUp(c: QuicConn, deadlineMs: int, deadline: MonoTime):
    proc() {.closure, raises: [CatchableError].} =
  result = proc() =
    if c.closing: raise closedError()
    if deadlineMs > 0 and remainingMs(deadline) <= 0:
      raise newException(TimeoutError,
        "navi: HTTP/3 request timed out after " & $deadlineMs & " ms")

proc request*(c: QuicConn, verb: string, path = "/",
              headers: openArray[(string, string)] = [], body = "",
              producer: proc(): string {.closure, raises: [CatchableError].} = nil,
              trailers: openArray[(string, string)] = [],
              deadlineMs = 0, readMs = 0, maxBody = 0, superseded: Superseded = nil):
              Http3Response =
  ## Issue an HTTP/3 request on an open connection and return status, body, and
  ## response headers and trailers. `verb` is the method (GET/POST/PUT/...), `headers`
  ## are extra request fields (names must be lowercase, per HTTP/3, and free of
  ## connection-specific fields). The body is either buffered (`body`) or streamed
  ## from `producer` (navi's `bodyStream`, pulled chunk by chunk); `trailers` are sent
  ## after the body as a trailing HEADERS section. Raises `QuicError` if it could not be
  ## sent, otherwise what `submittedError` and `checkEnd` say, `ResponseTooLargeError` for
  ## a response body over `maxBody` (0 = unlimited) among it.
  ##
  ## `deadlineMs` (0 = unbounded, the historical behavior) caps the whole blocking
  ## drive loop. Without it the sync backend had NO timeout at all on the buffered
  ## h3 leg -- `navi_h3_pump` waits on the ngtcp2 timer/socket, so a server that
  ## keeps a stream open forever (or drips a body glacially) wedged the calling
  ## thread indefinitely, unreachable by any of navi's timeout knobs (exposed by the
  ## stress chaos slowbody mode, which froze the single-threaded sync cell until the
  ## harness's external watchdog killed it). The streaming h3 paths already enforce
  ## deadlines (awaitHeaders/readStreamBody); this closes the same gap for the
  ## buffered path. On expiry the stream is freed and navi's `TimeoutError` raised,
  ## matching the timeout taxonomy of the h1/h2 backends. The check runs between pump
  ## cycles, and no cycle waits past the deadline. `readMs` (0 = unbounded) is how long
  ## the server may do nothing at all for the request, neither answer nor take the body.
  ##
  ## If `superseded` holds for the headers, they are all there is to the response, and it
  ## does not matter how it goes on.
  ##
  ## Raises `UnprocessedError` if the server promised that it did not process it.
  if c.handle == nil:
    raise newException(QuicError, "navi HTTP/3: connection is closed")
  if c.busy: raise newException(QuicError, "navi HTTP/3: the connection is in use")
  c.busy = true
  defer:
    c.busy = false
    c.idleSince = getMonoTime()
    if c.closing: c.close()
  let reqHdr = encodeH3Fields(headers)
  let reqTrl = encodeH3Fields(trailers)
  var b = body
  let streamed = producer != nil
  let deadline = deadlineAfter(deadlineMs)         # meaningful only if deadlineMs > 0
  let check = c.givenUp(deadlineMs, deadline)
  let pe = if streamed: H3PullEnv(producer: producer, givenUp: check) else: nil
                                                   # lives on this frame, borrowed by
  let pull = if streamed: h3PullThunk else: nil    # the drive
  let bp = if not streamed and b.len > 0: cast[ptr char](addr b[0]) else: nil
  let sid = navi_h3_submit(c.handle, verb.cstring, path.cstring, reqHdr.cstring, bp,
                           csize_t(if streamed: 0 else: b.len), pull, cast[pointer](pe),
                           reqTrl.cstring, 1, culonglong(maxBody),
                           culonglong(wireCap(maxBody)))
  if sid < 0:
    raise newException(QuicError, "navi HTTP/3 submit failed")
  var stalled = deadlineAfter(readMs)
  var moved = navi_h3_stream_moved(c.handle, sid)
  var broken = false
  defer:
    if broken:
      c.standing.look(c.handle)
      navi_h3_close(c.handle)
      c.handle = nil
  var asked = superseded == nil
  var unwanted = false
  var ends: MonoTime                               # if `unwanted`
  var head: Http3Response
  while true:                                      # drive until this stream completes
    if not asked and responseHead(c.handle, sid, head):
      asked = true
      unwanted = superseded(head.status, head.headers)
      if unwanted:
        if not skim(c.handle, sid): break
        ends = deadlineAfter(discardMs)
    if navi_h3_stream_done(c.handle, sid) != 0 or unwanted and remainingMs(ends) <= 0: break
    if navi_h3_draining(c.handle) != 0: break      # peer closed gracefully (#278)
    try: check()
    except CatchableError:
      c.freeStream(sid)
      raise
    var leftMs = if deadlineMs > 0: max(1, remainingMs(deadline)) else: maxBudgetMs
    if readMs > 0:
      let now = navi_h3_stream_moved(c.handle, sid)
      if now != moved:
        moved = now
        stalled = deadlineAfter(readMs)
      let ms = remainingMs(stalled)
      if ms <= 0:
        c.freeStream(sid)
        raise newException(TimeoutError, readTimeoutMsg(readMs))
      leftMs = min(leftMs, ms)
    if unwanted: leftMs = min(leftMs, max(1, remainingMs(ends)))
    if navi_h3_pump(c.handle, cint(leftMs)) != 0:
      if unwanted or navi_h3_stream_done(c.handle, sid) != 0:    # the answer came before the failure
        broken = true
        break
      let e = submittedError(c.handle, sid, h3Reason("navi HTTP/3 pump failed"),
                             connection = true)
      c.freeStream(sid)                              # (clears both)
      raise e
  if unwanted:
    c.freeStream(sid)
    return head
  if navi_h3_stream_done(c.handle, sid) == 0:      # connection drained before the response
    let e = submittedError(c.handle, sid, "navi HTTP/3 connection closed before response",
                           connection = true)
    c.freeStream(sid)
    raise e
  try:
    pe.raiseFailure()
    checkEnd(c.handle, sid, verb & " " & path)
  except CatchableError:
    c.freeStream(sid)
    raise
  var status: clong
  var blen, hlen, tlen: csize_t
  var rbody = newString(64 * 1024)
  var hbuf = newString(16 * 1024)
  var tbuf = newString(16 * 1024)
  # take_response reports the true sizes; grow and retry if our fixed buffers were too
  # small (it only consumes the stream once everything fits), so a large buffered
  # response is never silently truncated (#275, #276).
  while true:
    if navi_h3_take_response(c.handle, sid, addr status,
        cast[ptr char](addr rbody[0]), csize_t(rbody.len), addr blen,
        cast[ptr char](addr hbuf[0]), csize_t(hbuf.len), addr hlen,
        cast[ptr char](addr tbuf[0]), csize_t(tbuf.len), addr tlen) != 0:
      c.freeStream(sid)
      raise newException(QuicSubmittedError, "navi HTTP/3 take_response failed")
    if int(blen) <= rbody.len and int(hlen) <= hbuf.len and int(tlen) <= tbuf.len:
      break
    if int(blen) > rbody.len: rbody = newString(int(blen))
    if int(hlen) > hbuf.len: hbuf = newString(int(hlen))
    if int(tlen) > tbuf.len: tbuf = newString(int(tlen))
  c.sendResets()
  rbody.setLen(int(blen))
  hbuf.setLen(int(hlen))
  tbuf.setLen(int(tlen))
  Http3Response(status: int(status), body: rbody, headers: parseH3Fields(hbuf),
                trailers: parseH3Fields(tbuf))

proc get*(c: QuicConn, path = "/",
          headers: openArray[(string, string)] = []): Http3Response =
  ## Issue an HTTP/3 GET (convenience over `request`).
  c.request("GET", path, headers)

# --- blocking streaming read (stream()/SSE over h3, sync backend) -----------
# The sync twin of quic_async's submitStream/awaitHeaders/readStreamBody: submit a
# request, then drive the connection with navi_h3_pump between reads and pull the
# response incrementally. One stream in flight per sync QuicConn.

proc limitReads*(c: QuicConn, readMs, totalMs: int) =
  ## Bound the streaming reads below as the TCP transport bounds its own: each may wait
  ## `readMs` for the next piece of the response, and all of them together have
  ## `totalMs` from now. 0 = unbounded.
  c.readMs = readMs
  c.bounded = totalMs > 0
  c.deadline = deadlineAfter(totalMs)

proc submitStream*(c: QuicConn, verb, path: string,
                   headers: openArray[(string, string)] = [];
                   trailers: openArray[(string, string)] = []): int64 =
  ## Submit an h3 request for a streaming read; returns the stream id (< 0 on error).
  if c.handle == nil: return -1
  let reqHdr = encodeH3Fields(headers)
  let reqTrl = encodeH3Fields(trailers)
  # Not buffered: unread body sits in C memory only up to the per-stream QUIC
  # flow-control window (8 MiB; the stream's offset is credited as navi reads).
  # `maxResponseBytes` is enforced navi-side per chunk by stream_download's
  # `CappedDecoder`, which raises the same `ResponseTooLargeError`.
  navi_h3_submit(c.handle, verb.cstring, path.cstring, reqHdr.cstring, nil,
                 csize_t(0), nil, nil, reqTrl.cstring, 0, 0, 0)

type H3Turn* = proc(): int {.closure, raises: [CatchableError].}
  ## Runs before each wait of a streaming read, on the same thread. Yields the longest
  ## to wait in ms, -1 for no bound of its own. It is where a request body goes out while
  ## the response is read, and where a deadline or a cancellation raises.

proc submitUpload*(c: QuicConn, verb, path: string,
                   headers: openArray[(string, string)] = []): int64 =
  ## Like `submitStream`, with the send side left open for `uploadSend`/`uploadFinish`.
  if c.handle == nil: return -1
  navi_h3_upload_open(c.handle, verb.cstring, path.cstring, encodeH3Fields(headers).cstring)

proc uploadPending*(c: QuicConn, sid: int64): int64 =
  ## Body bytes queued or unacknowledged; -1 once `sid` takes no more.
  if c.handle == nil: -1'i64 else: navi_h3_upload_pending(c.handle, sid)

proc uploadSent*(c: QuicConn, sid: int64): bool =
  ## Whether the whole request, its end included, has been written to the wire.
  c.handle != nil and navi_h3_upload_sent(c.handle, sid) != 0

proc uploadSend*(c: QuicConn, sid: int64, data: string) =
  if c.handle == nil or data.len > 0 and
     navi_h3_tunnel_send(c.handle, sid, unsafeAddr data[0], csize_t(data.len)) != 0:
    raise newException(QuicSubmittedError, "navi HTTP/3 upload failed")

proc uploadFinish*(c: QuicConn, sid: int64, trailers: openArray[(string, string)] = []) =
  ## End the request body, followed by `trailers`.
  if c.handle == nil or navi_h3_upload_finish(c.handle, sid, encodeH3Fields(trailers).cstring) != 0:
    raise newException(QuicSubmittedError, "navi HTTP/3 upload failed")

type StreamWait = object
  ## A read that waits for the next piece of a response.
  stalled: MonoTime      ## when `readMs` runs out
  failure: string        ## how the connection broke. The caller looks at what arrived
                         ## before that and then waits again, which raises it.

proc startWait(c: QuicConn): StreamWait = StreamWait(stalled: deadlineAfter(c.readMs))

proc pump(c: QuicConn, sid: int64, turn: H3Turn, wait: var StreamWait) =
  ## One cycle on behalf of a read of `sid`. `readMs` bounds the wait for a silent
  ## server, so it starts again whenever the server takes some of the request body or the
  ## body producer comes up with more.
  if wait.failure.len > 0:
    raise submittedError(c.handle, sid, wait.failure, connection = true)
  let queued = c.uploadPending(sid)
  let turnMs = if turn == nil: -1 else: turn()
  if c.handle == nil: raise closedError()          # by the producer
  if c.uploadPending(sid) != queued: wait.stalled = deadlineAfter(c.readMs)
  var leftMs = if turnMs < 0: maxBudgetMs else: turnMs
  if c.bounded:
    let ms = remainingMs(c.deadline)
    if ms <= 0: raise newException(TimeoutError, "navi: request timed out")
    leftMs = min(leftMs, ms)
  if c.readMs > 0:
    let ms = remainingMs(wait.stalled)
    if ms <= 0: raise newException(TimeoutError, "navi: read timed out")
    leftMs = min(leftMs, ms)
  let unacked = c.uploadPending(sid)
  if navi_h3_pump(c.handle, cint(leftMs)) != 0:
    wait.failure = h3Reason("navi HTTP/3 pump failed")
  if c.uploadPending(sid) != unacked: wait.stalled = deadlineAfter(c.readMs)

proc awaitHeaders*(c: QuicConn, sid: int64, turn: H3Turn = nil):
    tuple[status: int, headers: seq[(string, string)]] =
  ## Drive the connection until `sid`'s response headers are in, then return status +
  ## headers (the stream stays open for the body). Raises on reset / transport error,
  ## and `TimeoutError` past the bounds set with `limitReads`.
  ##
  ## Only ever reached with `sid` already submitted, so no failure here is a bare
  ## `QuicError` (issue #378): the request is on the wire and the server may have
  ## processed it, so the caller may only fall back to h2/h1 when `mayLeaveH3` allows.
  ## That includes the closed-handle check below -- the handle was open at submit time, so
  ## finding it closed here says nothing about whether the request was processed.
  if c.handle == nil:
    raise newException(KeepAliveRaceError, "navi HTTP/3: connection is closed")
  var status: clong
  var hbuf = newString(16 * 1024)
  var ready: cint
  var wait = c.startWait()
  while true:
    var hlen: csize_t
    if navi_h3_response_headers(c.handle, sid, addr status,
                               cast[ptr char](addr hbuf[0]), csize_t(hbuf.len),
                               addr hlen, addr ready) != 0:
      raise newException(QuicSubmittedError, "navi HTTP/3 stream gone")
    if ready != 0:
      if int(hlen) > hbuf.len:          # header block did not fit: grow and re-read (#276)
        hbuf = newString(int(hlen))
        continue
      hbuf.setLen(int(hlen))
      var hs: seq[(string, string)]
      let parts = hbuf.split('\n')
      var i = 0
      while i + 1 < parts.len: hs.add((parts[i], parts[i + 1])); i += 2
      return (int(status), hs)
    if navi_h3_stream_done(c.handle, sid) != 0:   # ended before any headers => reset
      checkEnd(c.handle, sid, "stream")
      raise submittedError(c.handle, sid, "navi HTTP/3 stream ended before headers")
    if navi_h3_draining(c.handle) != 0:           # peer closed gracefully (#278)
      raise submittedError(c.handle, sid, "navi HTTP/3 connection closed before headers",
                           connection = true)
    c.pump(sid, turn, wait)

proc readStreamBody*(c: QuicConn, sid: int64, turn: H3Turn = nil): string =
  ## The next body chunk of `sid`, or "" at end of body (driving the connection until
  ## a chunk lands or the stream ends). Raises what `checkEnd` finds wrong with the end,
  ## and an `IOError` if the connection is lost.
  if c.handle == nil:
    raise newException(IOError, "navi HTTP/3: connection is closed")
  var buf = newString(64 * 1024)
  var eof: cint
  var wait = c.startWait()
  while true:
    let n = navi_h3_read_body(c.handle, sid, cast[ptr char](addr buf[0]),
                              csize_t(buf.len), addr eof)
    if n < 0: raise newException(IOError, "navi HTTP/3 stream gone")
    if n > 0: buf.setLen(int(n)); return buf
    if eof != 0:
      checkEnd(c.handle, sid, "stream")
      return ""
    if navi_h3_draining(c.handle) != 0:           # peer closed gracefully mid-stream (#278)
      raise newException(IOError, "navi HTTP/3 connection closed mid-stream")
    c.pump(sid, turn, wait)

proc streamTrailers*(c: QuicConn, sid: int64): seq[(string, string)] =
  ## The response trailer fields of `sid` (they land after the body EOF); "" if none.
  ## Read after `readStreamBody` returns "" and before `freeStream`.
  if c.handle == nil: return
  var tbuf = newString(16 * 1024)
  var tlen: csize_t
  while true:                          # grow and re-read if the block did not fit (#276)
    if navi_h3_response_trailers(c.handle, sid, cast[ptr char](addr tbuf[0]),
                                 csize_t(tbuf.len), addr tlen) != 0:
      return
    if int(tlen) <= tbuf.len: break
    tbuf = newString(int(tlen))
  tbuf.setLen(int(tlen))
  parseH3Fields(tbuf)

proc h3Get*(host: string, port: int, sni = "", path = "/", caFile = "",
            verify = true, pinnedKeys: seq[string] = @[]): Http3Response =
  ## One-shot convenience: open a connection, issue one GET, and close. For
  ## several requests to one origin, use `h3Open` + `get` + `close`. `caFile`,
  ## `verify` and `pinnedKeys` cover the common cases; pass a full `TlsConfig` to
  ## `h3Open` for anything else.
  let c = h3Open(host, port, sni,
                 TlsConfig(insecureSkipVerify: not verify, caFile: caFile, pinnedKeys: pinnedKeys))
  defer: c.close()
  result = c.get(path)

# --- how long the open of a WebSocket over h3 may take ------------------------

type WsH3Limit* = object
  ## One budget for all of it: `connect` or `total`, whichever is less, else
  ## `h3HandshakeDefaultMs`. Within it `read` bounds each wait for the server once the
  ## QUIC handshake is done. If that is the only one set it replaces the default there.
  budgetMs*, readMs*: int
  ends: MonoTime
  answerToo: bool               ## the budget covers the wait for the server's answer

proc initWsH3Limit*(connectMs, readMs, totalMs: int): WsH3Limit =
  let budgetMs = if connectMs > 0 and totalMs > 0: min(connectMs, totalMs)
                 else: establishMs(connectMs, totalMs, h3HandshakeDefaultMs)
  WsH3Limit(budgetMs: budgetMs, readMs: readMs, ends: deadlineAfter(budgetMs),
            answerToo: connectMs > 0 or totalMs > 0 or readMs <= 0)

proc answerMs*(l: WsH3Limit): int =
  ## What the budget leaves for the answer, 0 if that is not bounded by it.
  if l.answerToo: max(1, remainingMs(l.ends)) else: 0

proc spent*(l: WsH3Limit): bool = l.answerToo and remainingMs(l.ends) <= 0

proc timeoutError*(l: WsH3Limit): ref response.TimeoutError =
  newException(response.TimeoutError, connectTimeoutMsg(l.budgetMs))

proc openFailure*(l: WsH3Limit, e: ref QuicError): ref CatchableError =
  ## What the failure `e` of the QUIC handshake is to the caller, who has no fallback: a
  ## timeout like any other, if it is one.
  if remainingMs(l.ends) <= 0 and not (e of QuicTlsError): l.timeoutError() else: e

# --- WebSocket-over-h3, sync (a background pump thread) -----------------------
# QUIC needs its timers serviced continuously or the connection idle-times-out, but
# a sync app only calls in during send/receive. So a WebSocket has a pump thread
# that drives the connection for its whole life. The thread is the ONLY one that
# touches the ngtcp2/nghttp3 state (it is not thread-safe); the app thread talks to
# it through two queues + the wake pipe (navi_h3_wake only touches the pipe). The
# sync blocking API is unchanged -- this is purely behind the scenes.

# The pump needs Thread, so it exists only in a --threads:on build (Nim 2's
# default). private/websocket.nim gates the sync h3 WebSocket on the same condition
# and raises a clear error otherwise, so a --threads:off -d:naviHttp3 build still
# compiles and keeps h1/h2 WebSockets plus every h3 request path (#450).
when compileOption("threads"):
  import std/[atomics, locks]   # only the pump needs them
  from system/ansi_c import c_calloc, c_free, c_malloc

  # Nothing that two threads touch is on a Nim heap. Under orc and arc that is a part of the
  # thread which allocated: a block freed after it has ended, or in a child process that
  # does not have it, is written to memory that may be gone. That goes for `allocShared`,
  # and so for a `Channel`, too.
  type
    Chunk = object
      next: ptr Chunk
      len: int
      data: UncheckedArray[char]
    ChunkQueue = object
      ## Frame bytes on their way from one thread to the other.
      lock: Lock
      came: Cond
      first, last: ptr Chunk
      count: int

  proc zeroed(size: int): pointer =
    result = c_calloc(1, csize_t(size))
    if result == nil: raise newException(OutOfMemDefect, "navi: out of memory")

  proc open(q: var ChunkQueue) =
    initLock(q.lock)
    initCond(q.came)

  proc put(q: var ChunkQueue, data: string, len = data.len) =
    let chunk = cast[ptr Chunk](c_malloc(csize_t(sizeof(Chunk) + len)))
    if chunk == nil: raise newException(OutOfMemDefect, "navi: out of memory")
    chunk.next = nil
    chunk.len = len
    if len > 0: copyMem(addr chunk.data, addr data[0], len)
    withLock q.lock:
      if q.last == nil: q.first = chunk
      else: q.last.next = chunk
      q.last = chunk
      inc q.count
      signal(q.came)

  proc take(q: var ChunkQueue, wait: bool): ptr Chunk =
    ## The next chunk, for `c_free`, or nil if there is none and `wait` is off.
    withLock q.lock:
      while wait and q.first == nil: q.came.wait(q.lock)
      result = q.first
      if result != nil:
        q.first = result.next
        if q.first == nil: q.last = nil
        dec q.count

  proc len(q: var ChunkQueue): int =
    withLock q.lock: result = q.count

  proc close(q: var ChunkQueue) =
    while (let chunk = q.take(wait = false); chunk != nil): c_free(chunk)
    deinitCond(q.came)
    deinitLock(q.lock)

  type
    WsH3PumpObj = object
      conn: pointer                  ## H3Conn*; the pump thread drives it, wsClose frees it
      sid: int64
      readMs: int                    ## per-read stall bound for wsRecv; 0 = block indefinitely
      toApp: ChunkQueue              ## inbound frame bytes; "" signals peer-close / error
      full: Atomic[bool]             ## the pump waits for the app to take some of `toApp`
      toNet: ChunkQueue              ## outbound frame bytes queued by the app thread
      control: ControlBacklog        ## (used by the app thread only)
      sent: int64                    ## bytes given to `toNet` (used by the app thread only)
      written: Atomic[int64]         ## how many of them are on the wire
      over: Atomic[bool]             ## no more will be: the tunnel or the pump has ended
      stop: Atomic[bool]             ## wsClose asks the pump to wind down
      worker: ptr PumpWorker         ## the thread that runs it
    WsH3Pump* = ptr WsH3PumpObj      ## not a GC ref: two threads touch it
    PumpWorker = object
      ## A pump thread. It is never ended, but serves one WebSocket after the other, since
      ## Nim (as of 2.2.10) does not give the heap of a finished thread back: 84 KB each.
      ## So there are as many as there were WebSockets open at one time, and those without
      ## one sleep, which a process may end in.
      job: WsH3Pump                  ## what it runs
      given, done: ChunkQueue        ## an empty chunk for each job, and for each end of one
      next: ptr PumpWorker           ## in `idleWorkers`
      forks: int                     ## which process its thread is in, see `forked`
      thr: Thread[ptr PumpWorker]

  const wsInboundHighWater = 256
    ## Cap on frames queued to the app: past it the pump stops draining inbound and
    ## leaves bytes in the C buffer, so QUIC flow control back-pressures the peer
    ## instead of `toApp` growing without bound when the app is slow to receive.

  proc drainOutbound(p: ptr WsH3PumpObj): bool =
    ## Hand every queued outbound frame to the driver (which copies each). Returns
    ## false if a send fails (stream gone / OOM), so the pump can wind down instead of
    ## silently dropping frames.
    while true:
      let chunk = p.toNet.take(wait = false)
      if chunk == nil: return true
      let rc = navi_h3_tunnel_send(p.conn, p.sid, addr chunk.data, csize_t(chunk.len))
      c_free(chunk)
      if rc != 0: return false

  proc publish(p: ptr WsH3PumpObj, ended = false) =
    ## Tell a `wsSend` that waits how far its bytes have come.
    var queued, written: uint64
    let over = navi_h3_tunnel_progress(p.conn, p.sid, addr queued, addr written) != 0
    if p.written.load() == written.int64 and not (over or ended): return
    p.written.store(written.int64)
    if over or ended: p.over.store(true)       # after `written`, which it makes final
    navi_h3_notify(p.conn)

  proc wsPumpLoop(p: ptr WsH3PumpObj) =
    var buf = newString(64 * 1024)
    var eof: cint
    proc deliver(limit: int) =
      ## Hand what has arrived to the app, while fewer than `limit` chunks wait for it.
      ## `wsRecv` wakes the pump for the rest, so `full` is set before the last look.
      p.full.store(false)
      while eof == 0:
        if p.toApp.len >= limit:
          if p.full.load(): return
          p.full.store(true)
          continue
        let n = navi_h3_read_body(p.conn, p.sid, cast[ptr char](addr buf[0]),
                                  csize_t(buf.len), addr eof)
        if n > 0: p.toApp.put(buf, n.int)
        elif n == 0: break
        else: eof = 1
    while eof == 0 and not p.stop.load():
      if not p.drainOutbound(): break              # send-side error: stop pumping
      if navi_h3_flush(p.conn) != 0: break
      p.publish()
      if navi_h3_draining(p.conn) != 0: break      # peer closed the connection (#278)
      navi_h3_wait(addr p.conn, 1, high(cint))     # for input, a timer or a wake
      if navi_h3_service(p.conn) != 0: break
      deliver(wsInboundHighWater)                  # only while the app keeps up
    # However it ended, the app gets all that arrived before (no more than the stream's
    # flow-control window), unless it has hung up itself.
    if not p.stop.load(): deliver(int.high)
    # Flush any still-queued outbound (e.g. the WS Close frame the app just sent) BEFORE
    # the stream FIN, so a normal close delivers the close code/reason, not a bare FIN.
    # The app thread frees the conn (in wsClose, after the pump's end), so navi_h3_wake can never
    # race a freed connection.
    discard p.drainOutbound()
    discard navi_h3_tunnel_close(p.conn, p.sid)
    discard navi_h3_flush(p.conn)
    p.publish(ended = true)
    p.toApp.put("")                                # unblock a parked wsRecv with eof

  var
    idleWorkers: ptr PumpWorker                    # guarded by `idleLock`
    idleLock: Lock
    forks: int                                     # how many lie between this process and
                                                   # the one that navi was started in
  initLock(idleLock)

  when defined(posix):
    proc pthreadAtfork(prepare, parent, child: proc() {.noconv.}): cint
      {.importc: "pthread_atfork", header: "<pthread.h>".}

    proc forked() {.noconv.} =
      ## A fork copies the workers, but not their threads: the child has to start its own.
      ## Nor does it copy the thread that may have held the lock.
      idleWorkers = nil
      initLock(idleLock)
      inc forks

    discard pthreadAtfork(nil, nil, forked)

  proc runJobs(w: ptr PumpWorker) {.thread.} =
    while true:
      c_free(w.given.take(wait = true))
      wsPumpLoop(w.job)
      w.done.put("")

  proc startPump(p: WsH3Pump) {.raises: [ResourceExhaustedError].} =
    ## Have an idle worker run `p`, or a new one, which may fail.
    {.cast(gcsafe).}:
      withLock idleLock:
        p.worker = idleWorkers
        if p.worker != nil: idleWorkers = p.worker.next
    if p.worker == nil:
      let w = cast[ptr PumpWorker](zeroed(sizeof(PumpWorker)))
      w.given.open()
      w.done.open()
      w.forks = forks
      try: createThread(w.thr, runJobs, w)
      except ResourceExhaustedError:
        w.given.close()
        w.done.close()
        c_free(w)
        raise
      p.worker = w
    p.worker.job = p
    p.worker.given.put("")

  proc awaitPump(p: WsH3Pump) =
    ## Wait until `p` has ended, after which its worker is idle.
    let w = p.worker
    c_free(w.done.take(wait = true))
    {.cast(gcsafe).}:
      withLock idleLock:
        w.next = idleWorkers
        idleWorkers = w

  proc freePump(p: WsH3Pump) =
    ## Free the connection and the shared state of a pump that does not run.
    navi_h3_close(p.conn)
    p.toApp.close()
    p.toNet.close()
    c_free(p)

  proc openWsH3*(host: string, port: int, sni: string, tls: TlsConfig,
                 path: string, headers: seq[(string, string)],
                 connectMs = 0, readMs = 0, totalMs = 0, authority = ""):
                 tuple[pump: WsH3Pump, status: int, headers: seq[(string, string)]] =
    ## Open a dedicated h3 connection, do the Extended CONNECT handshake on this
    ## (single) thread, then hand the connection to a pump thread. Returns the pump
    ## and the response :status and fields (the caller checks 200). `tls` is navi's full TLS
    ## policy, honoured exactly as in `h3Open` (trust store, client credential,
    ## cipher bounds, SPKI pins and verify callback). `WsH3Limit` bounds everything: the
    ## QUIC handshake, the wait for the peer's SETTINGS, and the wait for the CONNECT
    ## response, so neither a black-holed UDP path nor a server that stalls after QUIC
    ## completes can hang the caller past it.
    ## `readMs` (0 = block indefinitely) is also carried to the pump as the per-read stall
    ## bound `wsRecv` enforces, mirroring h1/h2 where each read is bounded by the
    ## configured readMs.
    let name = if sni.len > 0: sni else: host
    let limit = initWsH3Limit(connectMs, readMs, totalMs)
    let dial = initH3Dial(@[], limit.budgetMs, 0, tls)
    let h = try: h3ConnectTo(host, dial, port, name, authority, tls)
            except QuicError as e: raise limit.openFailure(e)
    template failWs(e: ref CatchableError) =
      let failure = e        # first: navi_h3_close is free to record a reason of its own
      navi_h3_close(h)
      raise failure
    template failWs(msg: string) = failWs(newException(QuicError, msg))
    var ended = ""
    var submitted = -1'i64          # the stream of the CONNECT
    var stalled = deadlineAfter(readMs)
    template pumpWs(waitingFor: string) =
      ## One cycle, within what is left of the limits. A connection that ends
      ## is reported by the next call: the server may have closed it right behind what the
      ## caller waits for, so that is looked for once more.
      if ended.len > 0:
        if submitted < 0: failWs(ended)
        failWs(submittedError(h, submitted, ended, connection = true))
      if limit.spent: failWs(limit.timeoutError())
      var leftMs = if limit.answerMs > 0: limit.answerMs else: maxBudgetMs
      if readMs > 0:
        let ms = remainingMs(stalled)
        if ms <= 0:
          failWs(newException(response.TimeoutError, readTimeoutMsg(readMs)))
        leftMs = min(leftMs, ms)
      if navi_h3_pump(h, cint(leftMs)) != 0:
        ended = h3Reason("navi: the HTTP/3 connection failed before " & waitingFor)
      elif navi_h3_draining(h) != 0:
        ended = "navi: HTTP/3 connection closed before " & waitingFor
    # RFC 9220 / RFC 8441 3: an Extended CONNECT may only be sent once the peer's
    # SETTINGS has arrived AND enabled SETTINGS_ENABLE_CONNECT_PROTOCOL. Drive the
    # connection until that SETTINGS lands (a deterministic signal, not an idle guess),
    # then require the capability -- so a server without it fails fast with a clear
    # diagnostic instead of late via a stream reset (#393). Same gate, same wording as
    # the h2 path in private/websocket.nim.
    while navi_h3_peer_settings_seen(h) == 0: pumpWs("the server's SETTINGS")
    if navi_h3_peer_allows_connect(h) == 0:
      navi_h3_close(h)
      raise newException(response.ProtocolError, h3NoConnectProtocolErr)
    let reqHdr = encodeH3Fields(headers)
    let sid = navi_h3_open_connect(h, path.cstring, reqHdr.cstring, "websocket".cstring)
    if sid < 0: failWs(h3Reason("navi: h3 Extended CONNECT failed"))
    submitted = sid
    stalled = deadlineAfter(readMs)
    var status: clong
    var hbuf = newString(16 * 1024)
    var ready: cint
    var hlen: csize_t
    while true:                                    # pump until the response headers land
      if navi_h3_response_headers(h, sid, addr status, cast[ptr char](addr hbuf[0]),
                                  csize_t(hbuf.len), addr hlen, addr ready) != 0:
        failWs("navi: h3 stream gone")
      if ready != 0:
        if int(hlen) <= hbuf.len: break
        hbuf = newString(int(hlen))                # it did not fit: grow and re-read
        continue
      if navi_h3_stream_done(h, sid) != 0:         # reset: no response will come
        try: checkEnd(h, sid, "Extended CONNECT stream")
        except CatchableError as e: failWs(e)
        failWs(submittedError(h, sid, "navi: the Extended CONNECT stream ended"))
      pumpWs("the CONNECT response")
    navi_h3_enable_wake(h)
    let p = cast[WsH3Pump](zeroed(sizeof(WsH3PumpObj)))
    p.conn = h
    p.sid = sid
    p.readMs = readMs
    p.toApp.open()
    p.toNet.open()
    p.stop.store(false)
    try: p.startPump()                             # which now owns the connection
    except CatchableError:                         # thread exhaustion: do not leak
      p.freePump()
      raise
    hbuf.setLen(int(hlen))
    (p, int(status), parseH3Fields(hbuf))

  proc inherited(p: WsH3Pump): bool =
    ## Whether `p` is from before a fork, and so the parent's: nothing drives it here. Its
    ## pipes are shared, so a wait would take the signals that the parent waits for.
    p.worker.forks != forks

  proc checkOurs(p: WsH3Pump) =
    if p.inherited: raise newException(IOError, tunnelClosedErr)

  proc wsSend*(p: WsH3Pump, data: string, control: bool, totalMs: int) =
    ## Send a frame and wait until it is written, which takes room in the peer's window: at
    ## most `totalMs`, and at most `readMs` without the peer taking anything. A `control`
    ## frame does not wait, within the limit of `ControlBacklog`.
    p.checkOurs()
    p.toNet.put(data)
    p.sent += data.len
    navi_h3_wake(p.conn)
    if control and p.control.admits(data.len, p.sent, p.written.load()): return
    let ends = deadlineAfter(totalMs)
    var stalls = deadlineAfter(p.readMs)
    var before = p.written.load()
    while true:
      let over = p.over.load()                 # ahead of `written`, see `publish`
      let written = p.written.load()
      if written >= p.sent: return
      if over: raise newException(IOError, tunnelClosedErr)
      if written > before: (before = written; stalls = deadlineAfter(p.readMs))
      var ms = high(int32).int
      if p.readMs > 0:
        ms = min(ms, remainingMs(stalls))
        if ms <= 0: raise newException(response.TimeoutError, writeTimeoutMsg(p.readMs))
      if totalMs > 0:
        ms = min(ms, remainingMs(ends))
        if ms <= 0:
          raise newException(response.TimeoutError, "navi: request timed out")
      navi_h3_await(p.conn, cint(ms))

  proc wsGoodbye*(p: WsH3Pump, ms: int) =
    ## Give what was sent `ms` to get out, before `wsClose` drops the connection.
    if p.inherited: return
    let ends = deadlineAfter(ms)
    while not p.over.load() and p.written.load() < p.sent and remainingMs(ends) > 0:
      navi_h3_await(p.conn, cint(remainingMs(ends)))

  proc wsPeerBusy*(p: WsH3Pump, last: var int): bool =
    ## Whether the peer has made room for some of what was sent since the look that left
    ## `last`, with more still waiting for it.
    let written = p.written.load().int
    result = written > last and written < p.sent.int
    last = written

  proc wsDataWaiting*(p: WsH3Pump, ms: int): bool =
    ## True if an inbound chunk is queued within ~`ms` (coarse poll; for ws keepalive).
    p.checkOurs()
    var left = ms
    while true:
      if p.toApp.len > 0: return true
      if left <= 0: return false
      let step = min(left, 5)
      sleep(step)
      left -= step

  proc wsTake(p: WsH3Pump): string =
    ## The next chunk. The pump goes on once half of what it had queued is taken.
    let chunk = p.toApp.take(wait = true)
    result = newString(chunk.len)
    if chunk.len > 0: copyMem(addr result[0], addr chunk.data, chunk.len)
    c_free(chunk)
    if p.full.load() and p.toApp.len < wsInboundHighWater div 2:
      p.full.store(false)
      navi_h3_wake(p.conn)

  proc wsRecv*(p: WsH3Pump): string =
    ## Block for the next inbound chunk; "" once the connection has closed. With
    ## `readMs` set, the block is bounded by that per-read stall limit: the pump thread
    ## owns the QUIC state, so (unlike h1/h2's socket recv) we poll the inbound channel
    ## to a deadline instead of parking on a blocking `recv()`, and raise navi's
    ## TimeoutError once it lapses with nothing delivered -- matching h1/h2, where each
    ## read is bounded by readMs. With `readMs` 0 this is the original blocking recv.
    p.checkOurs()
    if p.readMs <= 0: return p.wsTake()
    if not p.wsDataWaiting(p.readMs):
      raise newException(response.TimeoutError, readTimeoutMsg(p.readMs))
    p.wsTake()

  proc wsClose*(p: WsH3Pump) =
    ## Stop the pump, wait for its end, then free the connection and shared state.
    ## Idempotent per WebSocket (the sync ws guards on `open`).
    if p == nil or p.inherited: return
    p.stop.store(true)
    navi_h3_wake(p.conn)
    p.awaitPump()
    p.freePump()
