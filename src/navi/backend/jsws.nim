## JavaScript WebSocket: a thin wrapper over the runtime's native `WebSocket`.
##
## The browser (or Node) does the RFC 6455 handshake and framing, so unlike the
## native backends this uses no codec, only the types, the close codes and the argument
## checks of `proto/ws`. The one real job is bridging the
## browser's event-callback model (`onmessage`/`onclose`) to navi's async
## `receive()`: incoming messages are queued, and a pending `receive` is resolved
## as they arrive. JavaScript-only, compiled solely through `import navi/js`.

when not defined(js):
  {.error: "navi/backend/jsws is JavaScript-only; compile with `nim js` via `import navi/js`.".}

import std/[asyncjs, deques, jsffi]
from ../proto/ws import WsMessage, WsMessageKind, WsMessageTooLarge, closeNormal,
                        closeGoingAway, closeProtocolError, closeInvalidPayload,
                        closeMessageTooBig, closeNoStatus, closeAbnormal, checkClose,
                        checkText
import ./[jserrors, jsscope]

export WsMessage, WsMessageKind, WsMessageTooLarge, closeNormal, closeGoingAway,
       closeProtocolError, closeInvalidPayload, closeMessageTooBig, closeNoStatus,
       closeAbnormal

type
  WebSocket* = ref object
    raw: JsObject
    queue: Deque[WsMessage]         ## messages received before a `receive` awaited them;
                                    ## a deque so `receive` pops the head in O(1) -- a
                                    ## `seq` + `delete(0)` was O(queue) per message and
                                    ## quadratic under a flood (#412)
    resolve: proc(m: WsMessage)     ## resolver of a pending `receive`, or nil
    open: bool
    over: bool                      ## nothing more may be received: the caller has closed
                                    ## it, or the peer's close has been reported
    failure: ref CatchableError     ## what ended it, if it was an error: raised by every
                                    ## later `receive`
    maxMessageBytes: int            ## cap on a received message; 0 = unlimited. The
                                    ## runtime has buffered a message by then (and has its
                                    ## own limit), so this is for parity with the native
                                    ## backends rather than a memory guard

# --- native WebSocket bindings ---
proc jsNewSocket(url: cstring): JsObject {.importjs: """((url) => {
  const native = WebSocket.prototype instanceof EventTarget;    // no `ws` or the like
  const undici = parseInt(globalThis.process?.versions?.undici);
  const real = globalThis[Symbol.for('undici.globalDispatcher.' + (undici < 8 ? 1 : 2))];
  if (!native || !undici || !real?.dispatch) return new WebSocket(url);
  const field = 'sec-websocket-protocol';
  const dispatch = (options, handler) => {
    const {[field]: _, ...headers} = options.headers;
    return real.dispatch({...options, headers}, handler);
  };
  return new WebSocket(url, {headers: {[field]: crypto.randomUUID()}, dispatcher:
    new Proxy(real, {get: (_, key) => key === 'dispatch' ? dispatch : real[key]})});
})(#)""".}
  ## Node's WebSocket (undici) looks a subprotocol that the server has selected up among
  ## those that were offered, and if none were, it throws where nothing can catch it: the
  ## server ends the program (#617). So it is told of an offer, one that no server can
  ## guess, which is taken out again before the request is sent, and the opening fails as it
  ## does in a browser.
  ##
  ## Everything else is the dispatcher that Node would have used: that of its own undici,
  ## since a program can have loaded another version as well, whose handlers differ. Node 26
  ## also reads from it how large a message may get.
proc jsSetBinary(s: JsObject) {.importjs: "#.binaryType = 'arraybuffer'".}
proc jsAddOpen(s: JsObject, cb: proc()) {.importjs: "#.addEventListener('open', #)".}
proc jsAddError(s: JsObject, cb: proc()) {.importjs: "#.addEventListener('error', #)".}
proc jsAddMessage(s: JsObject, cb: proc(ev: JsObject)) {.importjs: "#.addEventListener('message', #)".}
proc jsAddClose(s: JsObject, cb: proc(ev: JsObject)) {.importjs: "#.addEventListener('close', #)".}
proc jsSendText(s: JsObject, data: cstring) {.importjs: "#.send(#)".}
proc utf8(bytes: JsObject): cstring {.importjs:
  "new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(#)".}
proc jsSendBin(s: JsObject, data: JsObject) {.importjs: "#.send(#)".}
proc jsClose(s: JsObject, code: int, reason: cstring) {.importjs: "#.close(#, #)".}
proc jsCloseCodeless(s: JsObject) {.importjs: "#.close()".}
proc jsReadyState(s: JsObject): int {.importjs: "#.readyState".}

# --- event-payload helpers ---
# Binary crosses the JS boundary as raw bytes, not via cstring, because a Nim js
# string <-> JS string conversion transcodes UTF-8/UTF-16 and mangles bytes > 127.
# Both directions are a single bulk array copy: nim's js backend represents a
# `string` as a plain JS array of byte values, so `Array.prototype.slice.call` on a
# Uint8Array already IS a Nim string and `new Uint8Array(nimStr)` already IS its
# bytes. The old code paid one jsffi property access per byte in each direction
# (#412), which made a multi-MB message orders of magnitude slower than the copy.
proc dataIsString(ev: JsObject): bool {.importjs: "(typeof #.data === 'string')".}
proc dataAsString(ev: JsObject): cstring {.importjs: "#.data".}
proc evCode(ev: JsObject): int {.importjs: "#.code".}
proc evReason(ev: JsObject): cstring {.importjs: "#.reason".}

proc bytesOf(ev: JsObject): string
  {.importjs: "Array.prototype.slice.call(new Uint8Array(#.data))".}
  ## The message's ArrayBuffer as a Nim string, one byte per char, in one copy.

proc toU8(s: string): JsObject {.importjs: "new Uint8Array(#)".}
  ## A Uint8Array of `s`'s bytes, byte-exact, in one copy.

proc deliver(ws: WebSocket, m: WsMessage) =
  ## Hand a message to a waiting `receive`, or queue it for the next one.
  if ws.over: return
  if ws.resolve != nil:
    let r = ws.resolve
    ws.resolve = nil
    r(m)
  else:
    ws.queue.addLast(m)

proc finish(ws: WebSocket) =
  ## Nothing more is received: drop what is queued, and end a waiting `receive`, which
  ## then sees that it is over.
  ws.deliver(WsMessage(kind: wmClose))
  ws.over = true
  ws.queue.clear()

proc drop(ws: WebSocket) =
  ## Give the connection up. The runtime has no way to do so without a close frame, and
  ## none to send 1009 or the like either.
  if ws.open:
    ws.open = false
    ws.raw.jsCloseCodeless()
  ws.finish()

proc checkReceivable(ws: WebSocket) =
  ## Raise if there is nothing more to receive.
  if ws.failure != nil: rethrow ws.failure
  if ws.over: fail(IOError, "navi: receive on a closed WebSocket")

proc openWebSocket*(url: string, maxMessageBytes: int, scope: Scope): Future[WebSocket]
                    {.async.} =
  ## Construct the native WebSocket and resolve once it opens, or raise on error and at the
  ## end of `scope`.
  scope.check()
  var raw: JsObject
  refuse("invalid WebSocket URL '" & url & "'"): raw = jsNewSocket(cstring(url))
  jsSetBinary(raw)
  let ws = WebSocket(raw: raw, maxMessageBytes: maxMessageBytes)
  jsAddMessage(raw, proc(ev: JsObject) =
    if dataIsString(ev):
      ws.deliver(WsMessage(kind: wmText, data: $dataAsString(ev)))
    else:
      ws.deliver(WsMessage(kind: wmBinary, data: bytesOf(ev))))
  jsAddClose(raw, proc(ev: JsObject) =
    ws.open = false
    ws.deliver(WsMessage(kind: wmClose, closeCode: uint16(evCode(ev)), data: $evReason(ev))))
  try:
    await scope.run(newPromise(proc(resolve: proc()) =
      jsAddOpen(raw, proc() = resolve())
      jsAddError(raw, proc() = resolve())))    # error resolves too; readyState check below
  except CatchableError as e:
    raw.jsCloseCodeless()
    rethrow e
  if jsReadyState(raw) != 1:                    # 1 == OPEN
    fail(IOError, "navi: websocket failed to open")
  ws.open = true
  result = ws

proc send*(ws: WebSocket, data: string, binary = false): Future[void] {.async.} =
  ## Send a text (default) or binary message. Returns a (resolved) Future so the
  ## call site matches the native async backends (`await ws.send(...)`). Raises `IOError`
  ## once the WebSocket is closed (or closing); the runtime would drop the message, and
  ## `ValueError` for text that is not UTF-8.
  if not ws.open or jsReadyState(ws.raw) != 1:
    fail(IOError, "navi: send on a closed WebSocket")
  if not binary: checked: checkText(data)
  if binary: ws.raw.jsSendBin(toU8(data))
  else: ws.raw.jsSendText(utf8(toU8(data)))

proc receive*(ws: WebSocket): Future[WsMessage] {.async.} =
  ## Await the next message. Ping/pong are handled by the runtime; a close
  ## arrives as `wmClose`. A message over `maxMessageBytes` closes the connection and
  ## raises `WsMessageTooLarge`, as every later call does then. After a close, by the
  ## peer (once `wmClose` was returned) or your own, it raises `IOError`. Call it again only
  ## when it has returned: a `receive` while another one is waiting raises `ValueError`.
  yieldSlice()                      # thousands can be in the queue
  ws.checkReceivable()
  var m: WsMessage
  if ws.queue.len > 0:
    m = ws.queue.popFirst()
  else:
    if ws.resolve != nil:
      fail(ValueError, "navi: another receive() of this WebSocket is waiting")
    m = await newPromise(proc(resolve: proc(msg: WsMessage)) =
      ws.resolve = resolve)
    ws.checkReceivable()            # closed in the meantime?
  if m.kind == wmClose: ws.over = true
  if ws.maxMessageBytes > 0 and m.kind != wmClose and
     m.data.len > ws.maxMessageBytes:
    ws.failure = newError(WsMessageTooLarge,
      "navi: WebSocket message exceeds maxMessageBytes (" & $ws.maxMessageBytes & ")")
    ws.drop()
    rethrow ws.failure
  return m

proc close*(ws: WebSocket, code = closeNormal, reason = ""): Future[void] {.async.} =
  ## Close the connection. Idempotent. Returns a Future to match the native
  ## async backends (`await ws.close()`).
  ##
  ## `code` must be one that may appear on the wire (1000 to 1003, 1007 to 1014, 3000 to
  ## 4999) and `reason` UTF-8 of up to 123 bytes. Anything else raises `ValueError`, but
  ## only while a close frame would actually be sent. Once the socket is closed there is
  ## nothing to send, so mirroring a code `receive` reported (`ws.close(m.closeCode)`,
  ## which is 1005 or 1006 after a codeless close or an abrupt EOF) is a safe no-op.
  ## Same rule as the native clients; without it the runtime would throw its own
  ## `InvalidAccessError` instead.
  ##
  ## The runtime lets a script send only 1000 and 3000 to 4999. With any other code, such
  ## as `closeGoingAway`, the close frame has none, and the peer sees 1005.
  if not ws.open:
    ws.finish()
    return
  checked: checkClose(code, reason)
  ws.open = false
  ws.finish()
  if code == closeNormal or code in 3000'u16 .. 4999'u16:
    ws.raw.jsClose(int(code), utf8(toU8(reason)))
  else: ws.raw.jsCloseCodeless()

# --- WebSocket streaming (whole-message on js) ---
# The runtime's WebSocket delivers whole messages and fragments outbound internally,
# so js cannot stream at the frame level. These keep the `stream`/`each`/`stream(writer)`
# API compiling and correct, but a read yields the message as a single chunk and a
# write buffers until the block exits (documented parity limitation).

type
  WsSink = proc(chunk: string): Future[void]
  WsReader* = ref object
    ## A message being received incrementally. `kind` is the message type (or
    ## `wmClose` if a close arrived instead). Consume with `each`/`readChunk`.
    ws: WebSocket
    kind*: WsMessageKind
    closeCode*: uint16       ## set when `kind` is wmClose, or when a close ends the
                             ## stream early: the peer's code, 1005 when it sent none,
                             ## 1006 when the transport just ended (as `receive`)
    msg: string
    consumed: bool
  WsWriter* = ref object
    ws: WebSocket
    binary: bool
    buf: string
    done: bool               ## the `stream` block has ended

proc openStreamReader(ws: WebSocket): Future[WsReader] {.async.} =
  ## The runtime delivers whole messages, so a close can never interrupt one
  ## part-way here: it arrives as its own `wmClose`, and its `closeCode` carries
  ## straight over from the `CloseEvent` (which already reports 1005 for a codeless
  ## close and 1006 for a transport that just ended).
  let m = await ws.receive()
  result = WsReader(ws: ws, kind: m.kind, closeCode: m.closeCode, msg: m.data,
                    consumed: m.kind == wmClose)

proc readChunk*(r: WsReader): Future[string] {.async.} =
  ## The message as a single chunk (js cannot sub-stream), then "".
  if r.consumed: return ""
  r.ws.checkReceivable()
  r.consumed = true
  return r.msg

proc drain*(r: WsReader, sink: WsSink): Future[void] {.async.} =
  ## Give the message to `sink`. An exception of its own closes the connection.
  let c = await r.readChunk()
  if c.len == 0: return
  var taken = false
  try:
    await sink(c)
    taken = true
  except: rethrow caught("navi: sink failed: ")     # noqa: bare - the caller's code
  finally:
    if not taken: r.ws.drop()

template each*(r: WsReader; chunk, body: untyped): untyped =
  await r.drain(proc(chunk: string): Future[void] {.async.} = body)

template stream*(ws: WebSocket): untyped =
  ## Receive the next message as a (single-chunk) stream; see the note above.
  openStreamReader(ws)

proc openWriter(ws: WebSocket, binary: bool): WsWriter =
  ## Not constructed in the `stream` templates, whose `ws` parameter would replace the
  ## name of the field as well.
  WsWriter(ws: ws, binary: binary)

proc write*(w: WsWriter, data: string): Future[void] {.async.} =
  ## Buffer a fragment; the whole message is sent when the `stream` block exits.
  if w.done: fail(IOError, "navi: write after the end of the message")
  w.buf.add data

proc abandon(w: WsWriter) =
  ## The block has failed, which closes the connection.
  w.done = true
  w.ws.drop()

proc finishWrite(w: WsWriter): Future[void] {.async.} =
  if w.done: return
  w.done = true
  try: await w.ws.send(w.buf, binary = w.binary)
  except CatchableError as e:
    w.ws.drop()
    rethrow e

template streamOut(ws: WebSocket; writer: untyped; isBinary: bool; body: untyped) =
  block:
    let writer {.inject.} = openWriter(ws, isBinary)
    try: body
    except Defect as e:                      # which the next branch lets pass
      writer.abandon()
      rethrow e
    except:  # noqa: bare - the body is the caller's code
      writer.abandon()
      rethrow caught("navi: stream block failed: ")
    finally: await writer.finishWrite()      # also when `body` leaves by `return` or `break`

template stream*(ws: WebSocket; writer, body: untyped): untyped =
  ## Send the next message; `write` buffers fragments, sent whole on block exit.
  streamOut(ws, writer, false, body)

template streamBinary*(ws: WebSocket; writer, body: untyped): untyped =
  ## Like `stream(writer)`, but the message is binary.
  streamOut(ws, writer, true, body)
