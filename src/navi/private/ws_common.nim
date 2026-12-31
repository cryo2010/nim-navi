## What the WebSocket of every native client has in common, apart from the codec.
## `include`d by websocket.nim (sync) and impl_ws.nim (async) once they have declared their
## `WebSocket`. Not a standalone module.

export ws.WsMessage, ws.WsMessageKind, ws.closeNormal, ws.closeGoingAway,
       ws.closeProtocolError, ws.closeInvalidPayload, ws.closeMessageTooBig,
       ws.closeNoStatus, ws.closeAbnormal, ws.WsMessageTooLarge, ws.WsHandshakeError,
       ws.WsBusyError

type
  WsReader* = ref object
    ## A message being received incrementally. `kind` is the message type (or
    ## `wmClose` if a close arrived instead). Consume with `each`/`readChunk`.
    ws: WebSocket
    id: int                  ## see `WebSocket.streamed`
    kind*: WsMessageKind
    closeCode*: uint16       ## set when `kind` is wmClose, or when a close ends the
                             ## stream early: the peer's code, 1005 when it sent none,
                             ## 1006 when the transport just ended (as `receive`), and
                             ## 1002 or 1007 when a protocol error failed the connection
    first: string            ## the first data frame's payload, buffered by `stream`
    hasFirst: bool
    done: bool               ## the fin frame has been consumed
    failed: ref CatchableError  ## the error that ended the stream; see `readChunk`
    utf8: WsUtf8Scanner      ## running UTF-8 check for a text message (RFC 6455 8.1)
  WsWriter* = ref object
    ## A message being sent incrementally. `write` each fragment; the final frame is
    ## sent by the `stream` block on exit.
    ws: WebSocket
    message: WsFragmenter
    done: bool               ## the `stream` block has ended
    whole: bool              ## it ran to its end, and was not left early

proc protocol*(ws: WebSocket): string =
  ## The subprotocol the server selected from those offered in the
  ## `Sec-WebSocket-Protocol` header; "" when it selected none.
  ws.headers.get("sec-websocket-protocol")

proc handshakeHeaders(client: Navi, u: Url, own: Headers): Headers =
  ## What to send along with the handshake: like any request to `u` it gets
  ## `config.headers`, `config.auth` and the cookies of the jar, unless the caller's `own`
  ## has the field. (No digest: that needs a challenge first, and none is answered here.)
  var req = Request(url: u, headers: merge(client.config.headers, own))
  req.headers.addAuth(client.config.auth)
  applyCookies(client.jar, req)
  checkHandshake(u, req.headers)
  req.headers

proc keepCookies(client: Navi, u: Url, answer: Headers) =
  ## Those that the answer to the handshake sets, whether it accepts the WebSocket or not.
  storeCookies(client.jar, u, Response(headers: answer))

proc checkReceivable(ws: WebSocket) =
  ## Raise if there is nothing more to receive. For every frame, also one that has been
  ## read already: after a `close` it must be neither delivered nor answered.
  if ws.failure != nil: raise ws.failure.again
  if ws.over: raise newException(IOError, "navi: receive on a closed WebSocket")

proc begin(ws: WebSocket, r: WsReader, kind: WsMessageKind, first: sink string, done: bool) =
  ## Have `r` read the message that starts with `first`.
  inc ws.streamed
  ws.partial = not done
  r.id = ws.streamed
  r.kind = kind
  r.first = first
  r.hasFirst = true
  r.done = done

proc checkCurrent(r: WsReader) =
  ## Raise if a part of the message was skipped, or it would look like a whole one.
  if r.id != r.ws.streamed:
    r.done = true
    r.failed = newException(IOError, "navi: the rest of this WebSocket message was " &
      "skipped, because another one was asked for")
    raise r.failed

proc nextFrame(ws: WebSocket, f: var Frame): bool =
  ## The next frame for `receive`, if it is there. A message that is skipped comes in pieces,
  ## so that it takes no memory whatever its size.
  if ws.partial: ws.dec.nextPiece(f)
  else: ws.dec.next(f, ws.maxMessageBytes, ws.asmb.held, rejectMasked = true)

proc skipped(ws: WebSocket, f: Frame): bool =
  ## Whether `f`, read for somebody who asked for another message, is of one whose reader was
  ## left before its end. That reader cannot go on then.
  if not ws.partial or f.opcode in {opClose, opPing, opPong}: return false
  if f.opcode != opContinuation:
    raise newException(ValueError, "navi: new WebSocket data frame during a fragmented message")
  inc ws.streamed
  ws.partial = not f.fin
  true

proc checkNoWriter(ws: WebSocket) =
  ## A message must not start inside another one: the fragments of two would mix, and the
  ## peer fails the connection (RFC 6455 5.4). Raise instead of waiting for the end of the
  ## block: the caller may be in that block itself, which nothing here can tell.
  if ws.streaming:
    raise newException(WsBusyError, "navi: a stream(writer) block is open on this WebSocket")

proc openWriter(ws: WebSocket, binary: bool): WsWriter =
  ## Not constructed in the `stream` templates, whose `ws` parameter would replace the
  ## name of the field as well.
  ws.checkNoWriter()
  ws.streaming = true
  WsWriter(ws: ws, message: WsFragmenter(binary: binary))

proc bodyDone(w: WsWriter) = w.whole = true
  ## The block has run to its end.

proc abandon(w: WsWriter) =
  ## After a Defect: the message must not look complete, and the connection takes no other.
  w.done = true
  w.ws.open = false

proc protocolFailed(r: WsReader, e: ref CatchableError) =
  ## Record that a protocol error ended this stream. Every rejection on the reading
  ## path fails the connection with `closeCodeFor`, so the reader is left done and reporting
  ## that code whichever check rejected the peer: a close with a bad body or code
  ## and a masked close (rejected a step earlier, in `readDataFrame`, before the
  ## frame ever reaches the close handling) read identically to a caller that
  ## inspects the reader after catching.
  r.done = true
  r.closeCode = closeCodeFor(e)

proc cutOff(r: WsReader, code: uint16) =
  ## A close came before the end of the message, which must not pass for a whole one.
  r.done = true
  r.closeCode = code
  r.failed = newException(IOError,
    "navi: WebSocket closed in the middle of a message (code " & $code & ")")
