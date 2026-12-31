## The request algorithm, written once and shared by every engine backend.
##
## `performRequest` is a template so it can expand inside both a plain proc (sync)
## and an `{.async.}` proc (asyncdispatch/chronos). The transport ops (`connect`,
## `sendAll`, `recvSome`, `close`) and `await` are resolved at the instantiation
## site: real await in async backends, an identity template in the sync one. The
## request itself is sent by the backend while the response is read (`h1OpenDuplex` and
## `h2OpenDuplex` on sync, `h1OpenDuplex` and the h2 mux on the async ones), since a server
## may answer before it has the whole body. The templates here read that response.
##
## Connections are pooled per origin (keep-alive). A connection taken from the
## pool may have been closed by the server in the meantime, so a failed reused
## attempt is retried once on a fresh connection.

import std/[monotimes, times]
import ./helddefect, ./headers, ./url, ./request, ./response, ./decompress, ./redirect,
       ./retry, ./cookies, ./h2glue, ./digest, ./cancel,
       ./sinkgate
import ../proto/h1
import ../proto/h2/conn

const h1TruncatedErr* =
  "navi: http/1.1 response truncated (connection closed before the body completed)"
const h2TruncatedErr* =
  "navi: http/2 response truncated (connection closed before the stream completed)"
const uncleanEofErr* =
  "navi: connection reset, or closed without the close_notify of TLS; response may be truncated"
  # bodyLengthErr is defined in proto/h2/conn (shared with the h2 muxes).

template deliverWhole(resp: Response, sink: untyped) =
  ## Give the caller's sink a buffered body in one call. As with one that was streamed,
  ## `resp.body` is empty then, and `bodyTruncated` set if the sink stopped.
  mixin await
  let body = move resp.body
  try:
    # The wrapped sink is a bare closure (portable to js), so it carries no chronos raises
    # annotation; navi's contract is it raises at most CatchableError -- discharge
    # chronos's strict gcsafe/raises here, as the deliverChunk path does.
    {.cast(gcsafe).}:
      {.cast(raises: [CatchableError]).}:
        await sink(body)
  except SinkStopSignal:
    resp.bodyTruncated = true

template deliverRest*(ctx: typed) =
  ## Give the caller's sink a body that the middleware chain left in `ctx.res`: one from
  ## `mw.cache`, or from a middleware that did not call `next`.
  if not ctx.userSink.isNil and not ctx.gate.fed and ctx.res.body.len > 0:
    deliverWhole(ctx.res, ctx.userSink)

proc h1ExpectMs*(req: Request, produced: bool): int =
  ## How long to hold the body back for a `100 Continue` (#392), or 0. Three conditions,
  ## all necessary: the knob is on; the request carries content (RFC 9110 10.1.1 defines
  ## the expectation in terms of the body, and a server told to expect one it never gets
  ## would stall); and the head will really say `Expect: 100-continue`
  ## (`sendsExpectContinue`) rather than some other expectation the caller set, which no
  ## server answers with a 100. h1 only: h2/h3 have flow control and never see the field.
  if req.expectContinueMs > 0 and (produced or req.carriesBody()) and
     req.sendsExpectContinue(): req.expectContinueMs
  else: 0

proc h1NeedsUpload*(req: Request, produced: bool): bool =
  ## Whether the body goes out on its own, while the response is read, and not in one
  ## write with the head. That one write saves a small body a syscall and a TLS record
  ## (#244); there is no telling a server's early answer from an ordinary one then. A
  ## larger body, or one that is produced, chunked or held back, cannot be packed.
  ##
  ## The size is that of one write: beyond it the server may stop reading, with an answer
  ## that has to be read before it takes more, or closes.
  produced or req.trailers.len > 0 or req.body.len > h1CoalesceSize or
    h1ExpectMs(req, produced) > 0

proc raiseUnanswered*(parser: H1Parser, sendErr: ref CatchableError = nil) {.noreturn.} =
  ## The http/1.1 connection ended before any FINAL response headers. If a 1xx interim, or
  ## part of a head, had arrived the peer demonstrably began replying, so this is a
  ## truncation, never auto-replayed (as on h2). Otherwise it is the keep-alive race: a pooled connection
  ## that the server had already closed, or a fresh one dropped before responding.
  ## `KeepAliveRaceError` lets the caller replay the request on a fresh connection if it
  ## is idempotent, or has an Idempotency-Key (Go net/http; RFC 9110 9.2.2). A failed
  ## send (`sendErr`) means the same: part of the request may have been processed.
  if parser.responseBegan:
    raise newException(IOError,
      "navi: http/1.1 connection closed before the final response was complete")
  raise newException(KeepAliveRaceError,
    if sendErr != nil: "navi: http/1.1 send failed before any response: " & sendErr.msg
    else: "navi: http/1.1 connection closed before response")

template h1AwaitExpect*(transport, parser, gateMs: typed): bool =
  ## Wait (bounded) for the peer to say something about an `Expect: 100-continue`.
  ## Yields whether it closed the connection instead. The reads are `recvWithin`, the
  ## one bounded read that leaves the connection usable when it expires -- a per-read
  ## timeout is terminal, so it could not be used here. The loop re-reads on a partial
  ## head and on any interim response but the 100, which alone is the go-ahead (#626), and
  ## stops at a final one.
  mixin await, recvWithin
  block:
    var closed = false
    let gateEnd = getMonoTime() + initDuration(milliseconds = gateMs)
    while not (parser.continued or parser.headersReady):
      let leftMs = int((gateEnd - getMonoTime()).inMilliseconds)
      if leftMs <= 0: break
      let got = await recvWithin(transport, leftMs)
      if got.timedOut: break
      if got.data.len == 0:
        parser.eof()                       # peer closed instead of answering
        closed = true
        break
      parser.feed(got.data)
    closed

proc refusesBody*(parser: H1Parser): bool =
  ## After `h1AwaitExpect`: whether the server does not want the body. A final status that
  ## comes together with the 100 is no refusal: that server may well wait for the body before
  ## it goes on with its answer (#628). Not if the answer has ended, though.
  parser.finished or parser.headersReady and not parser.continued

template h1DiscardBody*(transport, parser: typed): bool =
  ## Read what is left of a body that nobody wants, if that is little and comes soon, and
  ## yield whether the connection can be used again. If not, it is of no interest how the
  ## body goes on, or whether it does. For when the whole request has been sent.
  mixin await, recvWithin, raiseCancellation
  block:
    var keep = parser.worthDraining(maxDiscardBytes)
    try:
      let ends = getMonoTime() + initDuration(milliseconds = discardMs)
      var room = maxDiscardBytes
      while keep and not parser.finished:
        let leftMs = int((ends - getMonoTime()).inMilliseconds)
        let got = await recvWithin(transport, leftMs)
        room -= got.data.len
        if got.data.len == 0 or room < 0: keep = false
        else: parser.feed(got.data)
      keep = keep and parser.keepAliveAfter()
    except CatchableError as e:
      raiseCancellation(e)
      if e of TimeoutError: raise            # it was the time of the request that ran out
      keep = false
    keep

template deliverChunk*(cd, sink, rawBody, encoding: typed, pause: untyped) =
  ## Feed one raw body slice through the capped decoder `cd` and `await` the
  ## decoded output into `sink`, piece by piece as it is decoded, with `pause` in
  ## between: where a request is given up, or the event loop gets a turn. Shared by the
  ## h1/h2 drain loops and the h3 leg. `encoding` is
  ## only consulted until the decoder resolves the content-encoding. The decoded
  ## buffer is navi's native body type (`string`), so its last use here moves it
  ## straight into the sink (into the async env on the async backends) with no
  ## copy; the raises cast discharges chronos's strict-raises obligation on the
  ## portable (annotation-free) sink type, as the middleware path does.
  mixin await
  cd.feed(rawBody, encoding)
  while cd.pending:
    if cd.expanding: await pause
    let decoded = cd.step()
    if decoded.len > 0:
      # single-threaded client; the sink need not be gcsafe (see h1.emitBody).
      {.cast(gcsafe).}:
        {.cast(raises: [CatchableError]).}:
          await sink(decoded)

template h1RequireCleanEof*(transport, parser: typed) =
  ## Guard a body that ended because the connection did. A read-until-close body has
  ## no end marker of its own, so the only proof that the peer meant to stop there is
  ## TLS's close_notify: without it an injected RST (or a bare FIN) truncates the body
  ## and the response still looks complete. In cleartext a FIN has to do, but a reset is
  ## no end either. `closedCleanly` tells.
  ## Length- and chunk-delimited bodies carry their own framing and are already
  ## checked by the parser, so they keep their behaviour and never reach this.
  mixin closedCleanly
  if parser.untilCloseBody() and not closedCleanly(transport):
    raise newException(IOError, uncleanEofErr)

type GiveUp* = object
  ## When a request is given up, for what cannot be interrupted to be checked against.
  cancel: CancelToken
  ends: MonoTime
  bounded: bool

proc initGiveUp*(totalMs: int, cancel: CancelToken): GiveUp =
  GiveUp(cancel: cancel, bounded: totalMs > 0,
         ends: getMonoTime() + initDuration(milliseconds = clamp(totalMs, 0, high(int32).int)))

proc check*(g: GiveUp) =
  ## Raise if the request was given up. For between two steps of decoding on the sync client,
  ## and after each pull from a producer: what one returns then, "" above all, may only be its reaction to that. If it was taken for the
  ## end of the body, the server would take the part it has for the whole.
  throwIfCancelled(g.cancel)
  if g.bounded and getMonoTime() >= g.ends:
    raise newException(TimeoutError, "navi: request timed out")

proc within*(producer: BodyProducer, g: GiveUp): BodyProducer =
  ## `producer`, which fails once the request was given up.
  if producer == nil: return nil
  result = proc(): string {.closure, raises: [CatchableError].} =
    result = producer()
    g.check()

template h1DrainBody*(transport, parser, sink, keep, decompress, cap: typed) =
  ## Read and parse the response body over `transport`. When `sink` is set the body
  ## is drained per read, decoded (if `decompress`), size-capped at `cap` decoded
  ## bytes, and `await`ed into the sink -- so a slow sink stalls the read loop
  ## (backpressure) instead of buffering, and the parser never holds the whole body.
  ## With a nil sink the body accumulates in the parser (buffered request), which holds
  ## the undecoded bytes to `cap`. Sets
  ## `keep` to whether the connection may be reused. Body bytes buffered during the
  ## header read are delivered first.
  mixin await, recvSome, decodePause, closedCleanly, BodySink
  block:
    let streaming = not sink.isNil
    if not streaming: parser.limitBody(cap)
    var cd = initCappedDecoder(decompress, cap)   # lazy decoder + running size cap
    template deliver() =
      if streaming:
        deliverChunk(cd, sink, parser.takeBody(), parser.contentEncoding(),
                     decodePause(transport))
    deliver()                               # body read alongside the headers
    while not parser.finished:
      let chunk = await recvSome(transport)
      if chunk.len == 0: parser.eof()       # completes a read-until-close body
      else: parser.feed(chunk)
      deliver()
      if chunk.len == 0:
        # A length- or chunked-delimited body that isn't `finished` at EOF was cut
        # short by a premature close. Raise rather than return the partial body as a
        # complete response (silent truncation). `eof` already completed a
        # read-until-close body, so `finished` here means a clean end.
        if not parser.finished:
          raise newException(IOError, h1TruncatedErr)
        h1RequireCleanEof(transport, parser)
        break
    if streaming and not cd.streamComplete:   # compressed stream cut short mid-decode
      raise newException(IOError, truncatedBodyErr)
    keep = parser.keepAliveAfter()

template h1ReadChunk*(transport, parser, capped: typed): string =
  ## Pull the next decoded body chunk over `transport`, or "" at end of body.
  ## `capped` (a `var CappedDecoder` field on the streaming handle) holds the
  ## persistent decode + size-cap state across calls. "" is returned only at true
  ## end of body; a decoder that buffers input without producing output loops for
  ## more. The caller does the terminal pool/close once "" comes back
  ## (`keepAliveAfter` is valid then). The single read/decode/cap path `drain` loops
  ## over.
  mixin await, recvSome, decodePause, closedCleanly
  block:
    var res = ""
    while true:
      if capped.pending:
        if capped.expanding: await decodePause(transport)
        res = capped.step()
        if res.len > 0: break
        continue                             # decoder buffered input; read more
      let raw = parser.takeBody()
      if raw.len == 0:
        if parser.finished:
          if not capped.streamComplete:      # compressed stream cut short mid-decode
            raise newException(IOError, truncatedBodyErr)
          break                              # end of body: res stays ""
        let chunk = await recvSome(transport)
        if chunk.len == 0:
          parser.eof()                       # completes a read-until-close body
          # A length/chunked body not `finished` at EOF was cut short. Raise instead
          # of looping on a socket that keeps returning "" (a busy hang) or ending
          # silently with a truncated body.
          if not parser.finished:
            raise newException(IOError, h1TruncatedErr)
          h1RequireCleanEof(transport, parser)
        else: parser.feed(chunk)
        continue
      capped.feed(raw, parser.contentEncoding())
    res

type H2Terminal* = object
  ## The terminal outcome of an h2 stream, captured by the caller before
  ## `takeResponse` clears the per-stream flags. Not a variant: these conditions
  ## are independent and checked in a fixed precedence order (a single
  ## discriminant would misrepresent them); the object exists so the seven
  ## captured signals travel as one named bundle instead of seven positional
  ## bools that are easy to transpose.
  connErr*: string          ## non-empty => connection-level error text
  tooLarge*: bool           ## response exceeded maxResponseBytes
  fieldsTooLarge*: bool     ## a header or trailer section of it was over the limit
  unprocessed*: bool        ## peer proved the request was not processed
  wasReset*: bool           ## RAW stream reset (RST_STREAM seen) -- NOT coerced with
                            ## `status == 0`, so the race branch below is not pre-empted
  responseBegan*: bool      ## ANY response HEADERS arrived (final OR a 1xx interim), so
                            ## a drop with no END_STREAM is a truncation, not a race
  noResponse*: bool         ## no final response status (`r.status == 0`): gone away before
                            ## a response. With `done` this is the abrupt-GOAWAY terminal;
                            ## without it, and with no response begun, it is the race
  done*: bool               ## the stream is over: ended, reset, or given up by the peer
                            ## with a GOAWAY
  ended*: bool              ## END_STREAM seen (false => truncated mid-stream)
  lengthBad*: bool          ## content-length / DATA length mismatch
  decoderComplete*: bool    ## body decoder ended cleanly

proc h2Terminal*(h2: H2Conn, sid: uint32, decoderComplete = true): H2Terminal =
  ## Read off `h2` how `sid` ended. Before `takeResponse`, which drops the stream.
  H2Terminal(connErr: h2.connError, tooLarge: h2.streamTooLarge(sid),
    fieldsTooLarge: h2.streamFieldsTooLarge(sid),
    unprocessed: h2.streamUnprocessed(sid), wasReset: h2.streamReset(sid),
    responseBegan: h2.responseBegan(sid), noResponse: not h2.headersReady(sid),
    done: h2.streamDone(sid), ended: h2.streamEnded(sid),
    lengthBad: h2.streamLengthMismatch(sid), decoderComplete: decoderComplete)

template raiseH2Terminal*(t: H2Terminal) =
  ## The canonical "h2 stream reached a terminal point" -> exception cascade,
  ## shared by every h2 read path (`h2ReadChunk`, `h2Finish`) and the
  ## pre-header classifier in `h2AwaitHeaders`. Order is load-bearing: a
  ## connection error and the oversize/unprocessed/reset outcomes take precedence over
  ## the race/truncation checks. `ended` is whether END_STREAM was seen (false => the
  ## peer died mid-stream, or gave the stream up with a GOAWAY); `decoderComplete` is
  ## whether the body decoder ended cleanly (a compressed body cut short is also a
  ## truncation). Falls through silently on a clean end.
  ##
  ## The keep-alive-race branch is the one consolidation point for every h2 read path:
  ## a drop with NO response begun (not even a 1xx interim), NO raw reset, NO connection
  ## error, and NO proven-unprocessed signal is the ambiguous race (request written, no
  ## response) -- `KeepAliveRaceError`, so the retry layer may replay it (idempotent, or
  ## any method with an Idempotency-Key). It sits AFTER the raw `wasReset` check (a
  ## pre-header RST is terminal, the peer may have processed it) and BEFORE the
  ## `noResponse` coercion (an abrupt GOAWAY with `done` set, or a 1xx-then-drop where a
  ## response DID begin, both stay a plain IOError). Every guard is load-bearing: `not
  ## responseBegan` keeps a begun-then-truncated response a truncation; `not done` keeps
  ## an abrupt GOAWAY(err) a plain reset.
  # (A response that had ended by then is not touched by what became of the connection.)
  if t.connErr.len > 0 and (t.wasReset or not t.ended):
    raise newException(IOError, "navi: http/2 " & t.connErr)
  if t.tooLarge:
    raise newException(ResponseTooLargeError,
      "navi: response exceeded maxResponseBytes")
  if t.fieldsTooLarge:
    raise newException(HeaderTooLargeError, h2FieldsTooLargeErr)
  if t.unprocessed:
    raise newException(UnprocessedError, "navi: http/2 request not processed")
  if t.wasReset:
    raise newException(IOError, "navi: http/2 request did not complete")
  if not t.responseBegan and not t.done:
    raise newException(KeepAliveRaceError, "navi: http/2 connection closed")
  if t.noResponse:
    raise newException(IOError, "navi: http/2 request did not complete")
  if not t.ended:
    raise newException(IOError, h2TruncatedErr)
  if t.lengthBad:
    raise newException(IOError, bodyLengthErr)
  if not t.decoderComplete:
    raise newException(IOError, truncatedBodyErr)

template h2ReadChunk*(transport, h2, sid, capped, trailersOut: typed): string =
  ## Pull the next decoded body chunk of an h2 stream over `transport` (the sync
  ## single-connection h2 path), or "" at end of stream, having dropped the stream.
  ## Sends any control frames the feed produces. Raises on reset / oversized /
  ## unprocessed / connection error, like the old drain loop. Persistent decode +
  ## cap state lives in `capped` (a `var CappedDecoder` field on the handle). At a clean
  ## end the trailer fields go into `trailersOut` (a `var Headers`).
  mixin await, sendAll, recvSome, decodePause
  block:
    var res = ""
    while true:
      if capped.pending:
        if capped.expanding: await decodePause(transport)
        res = capped.step()
        if res.len > 0: break
        continue
      let raw = h2.takeBody(sid)
      if raw.len > 0:
        capped.feed(raw, h2.contentEncoding(sid))
        continue
      if h2.streamDone(sid):                  # no more body: terminal, drop the stream
        let terminal = h2Terminal(h2, sid, capped.streamComplete)
        let ended = h2.takeResponse(sid)
        raiseH2Terminal(terminal)
        trailersOut = initHeaders(ended.trailers)
        break                                 # clean end: res ""
      let chunk = await recvSome(transport)
      if chunk.len == 0:                       # transport EOF before END_STREAM:
        raise newException(IOError, h2TruncatedErr)   # truncated, not a clean end
      let toSend = h2.feed(chunk)
      if toSend.len > 0: await sendAll(transport, toSend)
    res

template effectiveSink(sink, gate, ver, status, headers: typed): untyped =
  ## The sink to actually drain the body into at this drain site: the caller's
  ## `sink` when the gate is certain this response will be surfaced normally, else a
  ## nil sink of the same type (so the body buffers and the policy layer decides).
  ## A nil gate (no user sink) always yields nil. Evaluated after the headers are in.
  if gate != nil and gate.wantsDelivery(ver, status, headers): sink
  else: typeof(sink)(nil)

template h2AwaitHeaders*(transport, h2, sid: typed) =
  ## Read frames until the final response headers of `sid` are in. Raises if the stream
  ## fails before any headers (so the caller's retry/redirect loop can react), with the
  ## same errors as `h2Finish`.
  mixin await, sendAll, recvSome
  block:
    while not h2.headersReady(sid) and not h2.streamDone(sid):
      let chunk = await recvSome(transport)
      if chunk.len == 0: break
      let toSend = h2.feed(chunk)
      if toSend.len > 0: await sendAll(transport, toSend)
    if not h2.headersReady(sid):            # stream died before a response
      let terminal = h2Terminal(h2, sid)
      discard h2.takeResponse(sid)
      raiseH2Terminal(terminal)
      # Unreachable on a death (the cascade always raises), but keeps the `while` block
      # well-typed on the (impossible) fall-through.
      raise newException(KeepAliveRaceError, "navi: http/2 connection closed")

template h2Finish*(transport, h2, sid, head, sink, gate, decompress, cap: typed): Response =
  ## Finish an h2 exchange whose final headers, `head`, are in. The body goes to `sink` as DATA
  ## arrives (bounded memory; a slow sink stalls the read loop and, in turn, the peer),
  ## or is buffered when there is none or when `gate` says that this response is not the
  ## one to surface. Raises on reset / oversized / unprocessed, and drops the stream.
  ##
  ## A gated stop (the sink returned false -> SinkStopSignal) RSTs the stream, and the
  ## connection is kept.
  mixin await, sendAll, recvSome, decodePause, BodySink
  block:
    var r = head
    let eff = if gate == nil: sink
              else: effectiveSink(sink, gate, r.httpVersion, r.status, r.headers)
    var cd = initCappedDecoder(decompress, cap)
    template deliver() =
      if not eff.isNil:
        try:
          deliverChunk(cd, eff, h2.takeBody(sid), h2.contentEncoding(sid),
                       decodePause(transport))
        except SinkStopSignal:
          r.bodyTruncated = true
    deliver()                            # body queued during the header read
    while not r.bodyTruncated and not h2.streamDone(sid):
      let chunk = await recvSome(transport)
      if chunk.len == 0: break
      let toSend = h2.feed(chunk)
      if toSend.len > 0: await sendAll(transport, toSend)
      deliver()
    if r.bodyTruncated:
      let rst = h2.resetStream(sid)      # stop the peer; the connection stays reusable
      if rst.len > 0: await sendAll(transport, rst)
    else:
      let terminal = h2Terminal(h2, sid, eff.isNil or cd.streamComplete)
      r = toResponse(h2.takeResponse(sid))
      raiseH2Terminal(terminal)
    if not eff.isNil:
      r.body = ""                        # delivered to the sink
      if decompress and gate != nil: r.headers.markStreamed(r.status, gate.hopVerb)
    move r

template h1GatedFinish*(transport, parser, sink, gate, keep,
                        decompress, cap: typed): Response =
  ## Finish an h1 exchange whose headers are already parsed, routing the body either
  ## to the gated `sink` (when the gate wants this response delivered) or to the
  ## buffered path. Used at the three h1 drain sites when a user sink + gate are set.
  ## On a gated stop (the sink returned false -> SinkStopSignal) the body is left ""
  ## and `bodyTruncated` set, and the connection is not kept (keep = false), since a
  ## partially-read h1 response cannot be pooled.
  mixin await, recvSome, decodePause, closedCleanly, BodySink
  block:
    let snap = parser.toResponse()      # headers-only snapshot for the gate
    let eff = effectiveSink(sink, gate, snap.httpVersion, snap.status, snap.headers)
    var truncated = false
    if eff.isNil:
      setStreaming(parser, false)       # buffer: bytes that arrived with the headers
      var k = false                     # migrate from `pending` into `body`
      h1DrainBody(transport, parser, BodySink(nil), k, decompress, cap)
      keep = k
    else:
      var k = false
      try:
        h1DrainBody(transport, parser, eff, k, decompress, cap)
        keep = k
      except SinkStopSignal:
        truncated = true
        keep = false                    # a stopped h1 body left bytes on the wire
    var r = parser.takeResponse()
    if not eff.isNil:
      r.body = ""                        # delivered (or partly delivered) to the sink
      if decompress: r.headers.markStreamed(r.status, gate.hopVerb)
    if truncated:
      r.trailers = initHeaders()         # trailers are absent on an early stop, even
                                         # when they had already been parsed off the wire
    r.bodyTruncated = truncated
    move r

proc taken*(r: sink Response): Response = r
proc taken*(r: ref Response): Response = move r[]
  ## The response a transport hands over; by reference if it does so through a future, which
  ## would copy the body.

template run(client, req, sink: typed; asyncStream: typed = nil;
             userSink: typed = nil; gate: typed = nil): Response =
  ## Cookie handling around the backend's transport step. `transport` is
  ## resolved per entry: pool-based for sync, mux-based for the async backends.
  ## `asyncStream` (async only) is an awaited upload producer forwarded to the
  ## transport; nil on the sync path, where `transport` takes only (client, rq, sink).
  ## `userSink`/`gate` (when set) stream the final response body to the caller's
  ## gated sink; the `when compiles` ladder picks the widest form each backend's
  ## `transport` accepts, so the buffered `stream()`/batch call sites (no gate) and
  ## the sync path (no asyncStream) all compile unchanged.
  mixin transport, await
  block:
    var rq = req
    validateRequest(rq)                # reject header/host CR-LF injection
    applyCookies(client.jar, rq)
    when compiles(transport(client, rq, sink, asyncStream, userSink, gate)):
      var resp = taken(await transport(client, rq, sink, asyncStream, userSink, gate))
    elif compiles(transport(client, rq, sink, asyncStream)):
      var resp = await transport(client, rq, sink, asyncStream)
    else:
      var resp = await transport(client, rq, sink)
    throwIfCancelled(rq.abort)         # reported as timed out or cancelled already
    storeCookies(client.jar, rq.url, resp)
    noteAnswer(rq)
    move resp

template maybeDigest(client, rreq, resp, digestOrigin, attemptEnds, answered: typed;
                     userSink: typed = nil; gate: typed = nil) =
  ## On a 401 Digest challenge, when digest auth is configured, the request
  ## carries no Authorization yet, and it is still on the origin the credentials
  ## were configured for, compute the response and retry once. The origin check
  ## keeps digest credentials from being answered to a cross-origin redirect
  ## target (mirroring the Authorization stripping in `redirectRequest`; without
  ## it, digest would bypass that protection since the strip clears the header the
  ## first condition tests). Expands inline so the retry's `await`s run in the
  ## caller's async proc. `userSink`/`gate` (when set) stream a digest-protected
  ## FINAL body: the one-shot replay clears `gate.digestReady` first (its response is
  ## the surfaced one, so its body may reach the sink) and forwards the user sink.
  mixin BodySink
  # A streamed body (`bodyStream`) is never retried: its producer was pulled to
  # EOF on the first attempt and cannot rewind, so a digest replay would send a
  # truncated (empty) body. Return the 401 to the caller instead (mirrors the
  # retry layer's guard and the 307/308 guard in followRedirects).
  if isReplayable(rreq) and originKey(rreq.url) == digestOrigin:
    let auth = digestAnswer(rreq.settings.auth, rreq, resp)
    if auth.len > 0:
      rreq.headers["authorization"] = auth
      answered = true
      rreq.deadlineMs = attemptEnds.nextHopMs
      if gate != nil: gate.digestReady = false  # the replay's response is surfaced
      resp = run(client, rreq, BodySink(nil), nil, userSink, gate)

template drainBuffered*(resp, sink, gate, decompress, cap: typed, pause: untyped) =
  ## Deliver a body that a transport has whole (h3) to the gated `sink`, if `gate` wants
  ## this response delivered: in the pieces it decodes to, so that memory is bounded by
  ## what the server sent and not by what that expands to. `pause` is as in `deliverChunk`.
  mixin await, BodySink
  block:
    let eff = effectiveSink(sink, gate, resp.httpVersion, resp.status, resp.headers)
    if not eff.isNil:
      var cd = initCappedDecoder(decompress, cap)
      try:
        deliverChunk(cd, eff, move resp.body, resp.headers.contentEncoding, pause)
        if not cd.streamComplete: raise newException(IOError, truncatedBodyErr)
      except SinkStopSignal:
        resp.bodyTruncated = true
        resp.trailers = initHeaders()
      resp.body = ""
      if decompress: resp.headers.markStreamed(resp.status, gate.hopVerb)

template followRedirects*(client, startReq, resp: typed; asyncStream: typed = nil;
                         userSink: typed = nil; gate: typed = nil;
                         pause: untyped) =
  ## Issue `startReq`, following redirects into `resp`. Expands inline so its
  ## `await`s run in the caller's async proc. `asyncStream` (async only) is the
  ## awaited upload producer for the initial send; a streamed request is
  ## non-replayable, so it breaks before any redirect rewrite that would carry its
  ## body forward (below) and the producer is never pulled a second time. A rewrite
  ## that DROPS the body takes the producer with it (`bodyDropped`), so the next hop
  ## goes out bodiless rather than as a chunked request with an empty producer (#395).
  ## `userSink`/`gate` (when set) stream the FINAL body: this loop refreshes the
  ## gate's per-hop fields (hops, limit, whether this hop is replayable, its verb,
  ## and whether digest is still armed) before each `run`, so the drain site can tell
  ## whether the response is the surfaced one. `pause` runs between two steps of decoding
  ## a body: where a request is given up, or the event loop gets a turn.
  ##
  ## `startReq.deadlineMs` is the budget of all hops together: each gets what the ones
  ## before it have left. (On the async backends the guard around the attempt cuts them
  ## off anyway.)
  mixin BodySink, await
  var rreq = startReq
  let attemptEnds = initRetryDeadline(startReq.deadlineMs)
  let digestOrigin = originKey(startReq.url)   # digest creds only for this origin
  var hops = 0
  let limit = startReq.settings.redirectLimit
  # Set once a rewrite drops the body (303, or 301/302 off a non-GET/HEAD method).
  # `redirectRequest` clears the Request's own body/`bodyStream`/trailers, but the
  # async producer lives outside the Request, so it has to be dropped here too: a
  # bodiless GET must not go out as `Transfer-Encoding: chunked` with a producer that
  # is immediately at EOF (a lone `0\r\n\r\n` body), which several intermediaries log
  # or reject. Sticky: once dropped, no later hop has a body to send either (#395).
  var bodyDropped = false
  noteStart(rreq)
  while true:
    var answered = false          # this hop's Authorization answers a digest challenge
    if gate != nil:
      gate.hops = hops
      gate.redirectLimit = limit
      gate.hopReplayable = isReplayable(rreq)
      gate.hopVerb = rreq.verb          # with hopReplayable: does this hop break?
      # Digest is only in play on the original origin, before an Authorization is set
      # (mirrors maybeDigest's own guard); off any other hop the 401 is surfaced.
      gate.digestReady = rreq.settings.auth.kind == akDigest and
        not rreq.headers.contains("authorization") and
        originKey(rreq.url) == digestOrigin
    if bodyDropped:      # a rewrite dropped the body: send no body, chunked or not
      resp = run(client, rreq, BodySink(nil), nil, userSink, gate)
    else:
      resp = run(client, rreq, BodySink(nil), asyncStream, userSink, gate)
    maybeDigest(client, rreq, resp, digestOrigin, attemptEnds, answered, userSink, gate)
    decodeBody(resp, rreq.settings): pause
    let location = resp.headers.get("location")
    if shouldFollowRedirect(resp.status, hops, limit, location):
      # A hop that carries the body forward (307/308 always; 301/302 when the method
      # is already GET/HEAD, which is NOT rewritten -- redirect.nim) cannot be followed
      # with a streamed body: `bodyStream` (or an async producer, flagged by
      # `hasStreamedBody`) can't be rewound after the first attempt pulled it, so the
      # next hop would upload a truncated body. Return the redirect response to the
      # caller instead (#295). A hop that DROPS the body (303, and 301/302 off a
      # non-GET/HEAD method, both rewritten to a bodyless GET) carries no stream to
      # replay and is followed as usual.
      if not isReplayable(rreq) and preservesBody(resp.status, rreq.verb):
        break
      if not preservesBody(resp.status, rreq.verb):
        bodyDropped = true            # the producer goes with the body (#395)
      var follow = redirectRequest(rreq, resp.status, location, answered)
      noteRedirect(rreq, follow.url)
      follow.deadlineMs = attemptEnds.nextHopMs
      rreq = follow
      inc hops
    else:
      break

template performRequest*(client, req0: typed; cancel: CancelToken = nil;
                         asyncStream: typed = nil; userSink: typed = nil;
                         sinkGate: typed = nil;
                         callEnds: RetryDeadline = RetryDeadline()): Response =
  ## Buffered request with the full policy layer: retries with backoff, redirect
  ## following, decompression, size cap, and throw-on-non-2xx. Middleware (which
  ## can wrap, short-circuit, or observe) is composed around this by the entry
  ## module. `cancel` is checked between attempts (cooperative on the sync
  ## backend; the async backends also abort in-flight via their guard).
  ##
  ## `asyncStream` (async backends only) is an awaited pull-based upload producer,
  ## threaded outside the `Request` because its Future type is backend-specific.
  ## The request that carries one flags `hasStreamedBody`, so `isReplayable` treats
  ## it as non-replayable: it is sent once and never retried/redirected/digest-replayed,
  ## exactly like a sync `bodyStream`.
  ##
  ## `userSink`/`sinkGate` (when set) stream the FINAL response body to the caller's gated
  ## sink. The gate is filled once here with the retry/surfacing mirror (and its
  ## `attempt` updated per iteration); the streaming drain site is a best-effort
  ## optimization. The delivery RULE is enforced in ONE place: the fallback below.
  ## After the policy layer has settled on the surfaced response, if the sink was set,
  ## the body was not already streamed to it (bodyTruncated) and a buffered body
  ## remains, the whole (already decoded) body is delivered in one sink call and the
  ## body cleared. So a gate miss (retry-budget-exhausted final, unsupported digest
  ## algorithm) still delivers the final body exactly once. There is a gate without a sink
  ## as well, which tells the transport what bodies it need not wait for (`superseded`).
  mixin sleep, BodySink, guardedAttempt
  block:
    var req = req0
    var resp: Response
    var attempt = 0
    let policy = req.settings.retry
    let gate = orNew(sinkGate)
    gate.retryReplayable = isReplayable(req)
    gate.retryVerb = req.verb
    gate.policy = policy
    gate.wantsThrow = req.settings.wantsThrow
    gate.http = req.settings.http
    # `config.timeouts.total` covers the whole request including retries/redirects
    # and their backoff sleeps. The async backends enforce that with an outer `guard`
    # that aborts in-flight IO; the sync/batch paths have no such guard, so they carry
    # this cooperative deadline: it caps each backoff sleep and stops the retry loop
    # once the budget is spent, and threads the REMAINING budget into each attempt's
    # connect deadline via `req.deadlineMs` (issue #359). Armed once, here, so it spans
    # every attempt; or by the caller (`callEnds`), when a middleware may call this
    # several times for one request (#533). On the async backends `totalMsFor` (via
    # `deadlineMs`) is ignored at connect and `backoffWithinDeadline` only trims a sleep
    # the guard would preempt anyway, so behavior there is unchanged.
    let deadline = if callEnds.isActive: callEnds
                   else: initRetryDeadline(req.settings.totalMs)
    gate.ends = deadline
    # A streamed request body (`bodyStream`) can't be rewound once its producer has
    # advanced, so replaying it would send a truncated body. Such a request is never
    # retried -- not even a provably-unprocessed one, since the producer may already
    # have been pulled during the attempt.
    let bodyReplayable = isReplayable(req)
    while true:
      throwIfCancelled(cancel)
      throwIfCancelled(req.abort)
      if deadline.isSpent: raiseTotalTimeout(req.settings)
      # This attempt's budget: the remaining whole-request time, further capped by
      # `config.timeouts.attempt` when set (issue #375). On the sync/batch paths
      # `deadlineMs` bounds connect + reads directly; on the async backends it is
      # ignored at connect and the per-attempt slice is enforced by `guardedAttempt`
      # (below), which wraps this attempt in an inner `guard`. Either way, an attempt
      # timeout surfaces as a retryable error, while `total` exhaustion still stops
      # the loop via `backoffWithinDeadline`.
      let attemptMs = effectiveAttemptMs(deadline.attemptBudgetMs, req.settings.attemptMs)
      req.deadlineMs = attemptMs
      gate.attempt = attempt
      var gotResp = false
      try:
        guardedAttempt(client, req, resp, attemptMs, cancel, asyncStream, userSink, gate)
        gotResp = true
      except CatchableError as e:
        raiseCancellation(e)
        if e of HeldDefect: raise        # no other error may take its place
        throwIfCancelled(req.abort)      # nobody is waiting for another attempt
        # A half-delivered gated body must never be re-issued (it would double-feed
        # the sink), so once the sink has been fed, propagate rather than retry.
        if gate.fed: raise
        if e.isFinal: raise
        if not shouldRetryAfterError(attempt, bodyReplayable, req.verb, policy):
          raise # not retryable: propagate the transport error
      if gotResp and
         not shouldRetryAfterResponse(attempt, resp.status, bodyReplayable,
                                      req.verb, policy):
        break
      inc attempt
      let backoff = backoffWithinDeadline(deadline, backoffMs(attempt, resp, policy))
      # Budget exhausted (or a backoff sleep would overrun it): stop retrying and
      # surface what we have -- the last response if one arrived, else the timeout
      # matching the async guard's expiry (same TimeoutError/message). So is a response
      # whose body was given up for a retry that there is no time for after all.
      if backoff < 0:
        if gotResp and not resp.bodyTruncated: break
        raiseTotalTimeout(req.settings)
      throwIfCancelled(req.abort)
      await sleep(backoff)
    enforceMaxResponse(resp, req.settings.maxResponseBytes)
    enforceProtocol(req.settings, resp.httpVersion)  # strict: used proto in config.http
    if req.settings.wantsThrow and not resp.ok:
      raiseHttpError(req, resp)      # HttpError carries the buffered body
    # Delivery-rule fallback: the surfaced response is settled. If a gated sink was
    # set, the body was not already streamed to it (bodyTruncated) and a buffered body
    # remains, deliver the whole (already decodeBody-decoded) body in ONE sink call,
    # then clear it. This is the single place the delivery rule is enforced; the
    # streaming drain sites are just an optimization the gate may skip.
    when compiles(await userSink("")):
      if not userSink.isNil and resp.body.len > 0 and not resp.bodyTruncated:
        deliverWhole(resp, userSink)
    move resp
