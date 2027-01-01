## Sans-io WebSocket (RFC 6455): the frame codec, the opening-handshake key
## helpers, and an incremental frame decoder. No sockets here -- a backend does
## the HTTP/1.1 Upgrade over its transport, then pumps bytes through this codec.
##
## Client frames MUST be masked (RFC 6455 5.3); server frames MUST NOT be. The
## decoder handles both directions, so the same core drives a client and (in
## tests) a server.
##
## The module also builds under `nim js`. navi/js uses its types, close codes and checks,
## but not the codec: the browser or Node does the handshake and framing behind its own
## `WebSocket` (see backend/jsws.nim). The codec is portable Nim, though, and js is the target
## where `int` is 32 bits: `tests/js_ws_codec.nim` runs the vectors there so the
## 64-bit length guard is exercised on a real 32-bit `int` and not only on the
## 64-bit hosts the unit suite runs on.

import std/[strutils, base64, sequtils]
import ../core/[url, headers]

# SHA-1 for the accept hash: prefer OpenSSL EVP (hardware SHA) when TLS is linked
# and libcrypto resolves (linked in, or by soname on Linux; see backend/evpdigest),
# else the pure-Nim `checksums`. One hash per handshake, so this is for
# consistency, not throughput. `checksums/sha1` reaches std/endians, which is
# native-only, so the js target uses navi's own small SHA-1.
when defined(js):
  import ../private/sha1js
else:
  import checksums/sha1
  when defined(ssl):
    import ../backend/evpdigest

# The masking key (RFC 6455 5.3) and the handshake nonce (4.1) must come from a
# strong entropy source, so draw them from the OS CSPRNG via std/sysrand, or from
# the Web Crypto CSPRNG on js (std/sysrand has no JavaScript target). A guessable
# masking key defeats RFC 6455 5.3, so a JavaScript runtime without Web Crypto
# (pre-19 Node) raises instead of falling back to a seeded PRNG.
when defined(js):
  proc hasWebCrypto(): bool {.importjs:
    "(typeof globalThis.crypto !== 'undefined' && " &
    "typeof globalThis.crypto.getRandomValues === 'function')".}
  proc webCryptoBytes(n: int): seq[int] {.importjs:
    "Array.from(globalThis.crypto.getRandomValues(new Uint8Array(#)))".}
  proc randomBytes(n: int): string =
    ## `n` cryptographically-random bytes from the runtime's Web Crypto CSPRNG.
    if n <= 0: return ""
    if not hasWebCrypto():
      raise newException(IOError,
        "navi: no Web Crypto getRandomValues for WebSocket entropy")
    let bytes = webCryptoBytes(n)
    result = newString(n)
    for i in 0 ..< n: result[i] = char(bytes[i])
else:
  import std/sysrand
  proc randomBytes(n: int): string =
    ## `n` cryptographically-random bytes from the OS CSPRNG.
    result = newString(n)
    if n > 0 and not urandom(result.toOpenArrayByte(0, n - 1)):
      raise newException(IOError, "navi: failed to read OS entropy for WebSocket")

type
  Opcode* = enum
    opContinuation = 0x0
    opText = 0x1
    opBinary = 0x2
    opClose = 0x8
    opPing = 0x9
    opPong = 0xA

  Frame* = object
    fin*: bool
    opcode*: Opcode
    payload*: string
    masked*: bool      ## whether the received frame was masked (a server frame must not be)

  WsDecoder* = object
    head: Frame        ## of the frame whose header has been read: its `payload` is what
                       ## has arrived of the payload so far (see `next`)
    inFrame: bool      ## `head` is set: the payload, or the rest of it, is due next
    left: uint64       ## payload bytes still to be taken out of `buf`
    key: array[4, byte]  ## of a masked frame
    room: int          ## capacity of `head.payload`
    buf: string
    pos: int           ## read cursor into `buf`: bytes consumed by `next` but not
                       ## yet dropped. Popping a frame only advances the cursor, and
                       ## `feed` reclaims the consumed prefix (see `compact`), the
                       ## same shape h1's parser and the h2 frame decoder use.
                       ## Front-deleting per frame memmoved the whole remainder once
                       ## per frame, so decoding N small frames out of one read cost
                       ## O(N x buffered) instead of O(buffered) (#409).

const
  wsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"  ## RFC 6455 handshake magic
  wsVersion* = "13"
  # Close codes (RFC 6455 7.4.1); the common ones.
  closeNormal* = 1000'u16
  closeGoingAway* = 1001'u16
  closeProtocolError* = 1002'u16
  closeInvalidPayload* = 1007'u16  ## RFC 6455 7.4.1: text that is not valid UTF-8
  closeMessageTooBig* = 1009'u16   ## RFC 6455 7.4.1: a message exceeded a size limit
  closeNoStatus* = 1005'u16
    ## RFC 6455 7.1.5: surfaced (never sent on the wire) when a close frame carries
    ## no status code, so an application can distinguish it from an explicit 1000.
  maxFramePayload* = 64 * 1024 * 1024
    ## The largest single frame that `next` takes without a `maxMessageBytes` (64 MiB).
  maxPieceBytes* = 64 * 1024
    ## The most that `nextPiece` gives at a time.

# --- opening handshake ---

proc genKey*(): string =
  ## A fresh random 16-byte Sec-WebSocket-Key, base64-encoded (RFC 6455 4.1).
  base64.encode(randomBytes(16))

proc sha1Bytes(s: string): string =
  ## Raw 20-byte SHA-1 of `s`, from EVP (hardware), the checksums fallback, or
  ## navi's own pure-Nim SHA-1 on js.
  when defined(js):
    sha1Raw(s)
  else:
    when defined(ssl):
      if evpAvailable(): return evpSha1Raw(s)
    let digest = Sha1Digest(secureHash(s))
    result = newString(digest.len)
    for i in 0 ..< digest.len: result[i] = char(digest[i])

proc acceptFor*(key: string): string =
  ## The Sec-WebSocket-Accept value for `key`: base64(SHA1(key + GUID)). Used by
  ## a server to answer and by the client to validate the 101 response.
  base64.encode(sha1Bytes(key & wsGuid))

proc wsExtraFields*(headers: Headers): seq[(string, string)] =
  ## The user headers to carry on an Extended CONNECT (h2 RFC 8441 / h3 RFC 9220):
  ## connection-specific / hop-by-hop fields dropped (the pseudo-headers are added by
  ## the backend), plus sec-websocket-version. Shared by all clients so the policy
  ## stays in one place.
  ##
  ## The h1-only handshake fields go too. RFC 8441 3 drops the key/accept exchange
  ## over Extended CONNECT, so a caller's copy is at best noise and at worst a
  ## field the origin answers instead of the real handshake; `http2-settings`
  ## belongs to the h2c upgrade (RFC 7540 3.2) and is meaningless here. And
  ## sec-websocket-version is appended below, so a caller's copy is dropped rather
  ## than emitted twice: duplicate fields are concatenated into "13, 8" by the
  ## receiver (RFC 9110 5.2) and fail version negotiation.
  ##
  ## So do a field that a `Connection` header names, which is for the next hop only (RFC 9110
  ## 7.6.1) and which nobody can tell once that header is gone, and a `TE` other than
  ## "trailers", which h2 and h3 forbid (RFC 9113 8.2.2, RFC 9114 4.2).
  let nominated = headers.nominated
  for (k, v) in headers.pairs:
    let lk = k.toLowerAscii
    let v = v.strip(chars = blanks)                 # as for a request
    if lk in nominated or (lk == "te" and v.toLowerAscii != "trailers"): continue
    if lk in connectionFields or
       lk in ["host", "proxy-authorization", "content-length", "http2-settings",
              "sec-websocket-key", "sec-websocket-accept",
              "sec-websocket-version"]: continue
    result.add((lk, v))
  result.add(("sec-websocket-version", wsVersion))

proc checkHandshake*(u: Url, headers: Headers) =
  ## Refuse a field name that is no token, and a CR, LF or NUL in the caller's fields or in
  ## the URL's target or host, which
  ## would splice extra headers, or a whole second request, into the connection. Over
  ## h2/h3 it would do so behind a gateway that translates to HTTP/1.1. The WebSocket path
  ## never builds a `Request`, so the engine's `validateRequest` never sees these: every
  ## opener has to call this before it dials, whatever the transport.
  if hasCtlChars(u.requestTarget) or hasCtlChars(u.authority):
    raise newException(UrlError,
      "navi: invalid WebSocket URL (target or host contains CR, LF, or NUL)")
  for (k, v) in headers.pairs: validateField("WebSocket header", k, v)

# --- frame codec ---

proc applyMask(dst: var string, dstStart: int, src: string, srcStart, n: int,
               key: array[4, byte]) =
  ## dst[dstStart+i] = src[srcStart+i] xor key[i mod 4] for i in 0..<n, eight bytes
  ## at a time (RFC 6455 masking is per-byte; masking every payload byte of every
  ## client frame is the hot path). The 4-byte key is repeated into a uint64 and
  ## XORed word-wise; because each chunk starts at a multiple of 8 (a multiple of the
  ## 4-byte key period) the alignment holds, and copyMem keeps byte order so the
  ## result is endianness-independent. A scalar tail finishes the last <8 bytes.
  ## js has no copyMem (and no pointers), so that target runs the scalar loop over
  ## the whole payload; it is the compile-only target, never navi/js's hot path.
  if n <= 0: return
  var i = 0
  when not defined(js):
    var mask8: array[8, byte]
    for j in 0 ..< 8: mask8[j] = key[j and 3]
    var m64: uint64
    copyMem(addr m64, addr mask8[0], 8)
    while i + 8 <= n:
      var w: uint64
      copyMem(addr w, unsafeAddr src[srcStart + i], 8)
      w = w xor m64
      copyMem(addr dst[dstStart + i], addr w, 8)
      i += 8
  while i < n:
    dst[dstStart + i] = char(byte(src[srcStart + i]) xor key[i and 3])
    inc i

proc encodeFrame*(opcode: Opcode, payload: string, masked = true,
                  maskKey = "", fin = true): string =
  ## Serialize one frame. Client callers keep `masked` true; `maskKey` (4 bytes)
  ## is generated when empty -- pass a fixed one only for deterministic tests.
  ## `fin = false` marks a non-final fragment (continued by more frames).
  result = newStringOfCap(payload.len + 14)
  result.add char((if fin: 0x80 else: 0) or ord(opcode))   # FIN + opcode; RSV clear
  let n = payload.len
  let maskBit = if masked: 0x80 else: 0
  if n < 126:
    result.add char(maskBit or n)
  elif n <= 0xFFFF:
    result.add char(maskBit or 126)
    result.add char((n shr 8) and 0xFF)
    result.add char(n and 0xFF)
  else:
    result.add char(maskBit or 127)
    # Emit the 8 length bytes out of a uint64: `int` is 32 bits on js (and on
    # 32-bit natives), where a shift past 31 is undefined rather than zero.
    let n64 = uint64(n)
    for shift in countdown(56, 0, 8):
      result.add char(uint8((n64 shr uint64(shift)) and 0xFF'u64))
  if masked:
    var keyStr = maskKey
    if keyStr.len != 4:
      keyStr = randomBytes(4)
    result.add keyStr
    var key: array[4, byte]
    for i in 0 ..< 4: key[i] = byte(keyStr[i])
    let off = result.len
    result.setLen(off + n)
    applyMask(result, off, payload, 0, n, key)
  else:
    result.add payload

const wsCompactMin = 8 * 1024
  ## Smallest consumed prefix worth shifting the retained bytes for (see `compact`).
const wsKeptMax = 1024 * 1024
  ## Largest buffer to keep for the next read. No read brings that much: it is what `next`
  ## had gathered of a frame that is then read with `nextPiece`.

proc compact(d: var WsDecoder) =
  ## Reclaim the consumed prefix of the frame buffer. A read whose frames are all
  ## decoded leaves nothing retained, which costs a `setLen(0)` and keeps the
  ## capacity for the next read. Otherwise the retained tail moves down IN PLACE,
  ## and only once the prefix is both worth reclaiming and at least as large as
  ## what the move copies, so shifting stays amortized O(1) per byte rather than
  ## re-copying a large remainder on every feed to drop a few consumed bytes.
  if d.pos == 0: return
  if d.pos >= d.buf.len:
    if d.buf.len > wsKeptMax: d.buf = "" else: d.buf.setLen(0)
  elif d.pos >= wsCompactMin and d.pos >= d.buf.len - d.pos:
    let keep = d.buf.len - d.pos
    when defined(js):                     # no moveMem (and no pointers) on js
      for i in 0 ..< keep: d.buf[i] = d.buf[d.pos + i]
    else:
      moveMem(addr d.buf[0], addr d.buf[d.pos], keep)
    d.buf.setLen(keep)
  else:
    return                                # leave the prefix; the cursor skips it
  d.pos = 0

proc feed*(d: var WsDecoder, data: string) =
  ## Supply received bytes, first dropping whatever `next` has already consumed.
  d.compact()
  d.buf.add data

proc buffered*(d: WsDecoder): int = d.buf.len - d.pos
  ## Bytes received but not yet consumed by `next`: any whole frames still waiting to be
  ## popped, and a partial frame that it has not seen.

proc bufferLen*(d: WsDecoder): int = d.buf.len
  ## The retained buffer, consumed prefix included. Diagnostic: it lets a test
  ## assert the buffer stays bounded across feed/consume cycles instead of growing
  ## with the number of frames decoded.

type
  WsInvalidUtf8* = object of ValueError
    ## The peer sent text or a close reason that is not valid UTF-8. The caller should
    ## close with `closeInvalidPayload` (1007), see `closeCodeFor`.
  WsMessageTooLarge* = object of CatchableError
    ## A message would exceed the caller's `maxMessageBytes`. The caller should close with
    ## `closeMessageTooBig` (1009).
  WsBusyError* = object of IOError
    ## Nothing was sent, because a `stream(writer)` block has a message under way. The
    ## WebSocket is fine: try again after the block.

proc tooLarge(maxMessageBytes: int): ref WsMessageTooLarge =
  newException(WsMessageTooLarge,
    "navi: WebSocket message exceeds maxMessageBytes (" & $maxMessageBytes & ")")

proc readHeader(d: var WsDecoder, rejectMasked: bool): bool =
  ## Read a frame's header, and everything that can be told from it, into `head`. False
  ## when more bytes are required.
  if d.inFrame: return true
  let base = d.pos
  let avail = d.buf.len - base
  if avail < 2: return false
  let b0 = ord(d.buf[base])
  let b1 = ord(d.buf[base + 1])
  if (b0 and 0x70) != 0:        # RFC 6455 5.2: RSV1/2/3 must be 0 (no extension negotiated)
    raise newException(ValueError, "navi: WebSocket reserved bit (RSV) set")
  # Map the 4-bit opcode explicitly: Opcode has holes (0x3-0x7 and 0xB-0xF are
  # reserved), so a blind int-to-enum conversion is unsafe. A reserved opcode
  # must fail the connection (RFC 6455 5.2).
  let opcode = case b0 and 0x0F
    of 0x0: opContinuation
    of 0x1: opText
    of 0x2: opBinary
    of 0x8: opClose
    of 0x9: opPing
    of 0xA: opPong
    else: raise newException(ValueError,
      "navi: reserved WebSocket opcode 0x" & toHex(b0 and 0x0F, 1))
  let fin = (b0 and 0x80) != 0
  let masked = (b1 and 0x80) != 0
  if masked and rejectMasked:   # RFC 6455 5.1: a server->client frame must not be masked
    raise newException(ValueError, "navi: masked WebSocket frame received from server")
  # The length is a uint64 throughout: `int` is only 32 bits on some targets (32-bit
  # natives, and the js backend), where the high word would silently get lost and let the
  # peer under-declare a frame.
  var length = uint64(b1 and 0x7F)
  if opcode in {opClose, opPing, opPong}:       # RFC 6455 5.5: control frames must be
    if length > 125:                            # <= 125 bytes and never fragmented
      raise newException(ValueError, "navi: WebSocket control frame over 125 bytes")
    if not fin:
      raise newException(ValueError, "navi: fragmented WebSocket control frame")
  let extended = if length == 126: 2 elif length == 127: 8 else: 0
  var pos = base + 2 + extended
  if d.buf.len < pos + (if masked: 4 else: 0): return false
  if extended > 0:
    length = 0
    for i in base + 2 ..< pos: length = (length shl 8) or uint64(ord(d.buf[i]))
    if (length shr 63) != 0:                    # RFC 6455 5.2 forbids it
      raise newException(ValueError, "navi: WebSocket frame length is invalid")
  if masked:
    for i in 0 ..< 4: d.key[i] = byte(d.buf[pos + i])
    pos += 4
  d.head = Frame(fin: fin, opcode: opcode, masked: masked)
  d.left = length
  d.room = 0
  d.pos = pos
  d.inFrame = true
  true

proc take(d: var WsDecoder, n: int) =
  ## Move `n` bytes of payload from the buffer to the end of `head.payload`. Not with a
  ## `d.buf[a ..< b]` slice, which would add a second allocation and a per-byte loop (Nim's
  ## string slice; see #400).
  let have = d.head.payload.len
  if have + n > d.room:
    # Never more capacity than the frame needs, but only as the bytes arrive: the length
    # is no more than the peer's word. In steps of four, since what the last one leaves
    # behind is not reused (what is ahead of the bytes is address space only).
    let whole = uint64(have) + d.left
    d.room = int(min(whole, max([uint64(have + n), 4 * uint64(d.room), uint64(maxPieceBytes)])))
    var bigger = newStringOfCap(d.room)
    bigger.add d.head.payload
    d.head.payload = move(bigger)
  d.head.payload.setLen(have + n)
  if n > 0:
    when defined(js):                             # no copyMem on the js target
      for i in 0 ..< n: d.head.payload[have + i] = d.buf[d.pos + i]
    else:
      copyMem(addr d.head.payload[have], unsafeAddr d.buf[d.pos], n)
  d.pos += n
  d.left -= uint64(n)

proc takeFrame(d: var WsDecoder, f: var Frame): bool =
  ## The frame whose header has been read, once all of it is there.
  d.take(int(min(d.left, uint64(d.buf.len - d.pos))))
  if d.left > 0: return false
  f = move(d.head)
  d.inFrame = false
  if f.masked: applyMask(f.payload, 0, f.payload, 0, f.payload.len, d.key)
  true

proc next*(d: var WsDecoder, f: var Frame, maxMessageBytes = 0, held = 0,
           rejectMasked = false): bool =
  ## Pop one complete frame from the buffer, unmasking if needed. Returns false
  ## when more bytes are required. Consuming a frame only advances the read
  ## cursor; those bytes are reclaimed by the next `feed`. The payload of a frame that has
  ## arrived in part is taken out as well, so what is buffered stays near its size.
  ##
  ## Raises `WsMessageTooLarge` as soon as the header tells that the frame does not fit in
  ## a message of `maxMessageBytes`, of which there are `held` bytes already (see
  ## `WsAssembler`). Without that limit a frame may have `maxFramePayload`, and a peer can
  ## grow a message for good with continuation frames.
  ##
  ## `rejectMasked` is for a client, to which nothing may be sent masked.
  if not d.readHeader(rejectMasked): return false
  if d.head.opcode in {opContinuation, opText, opBinary}:
    let size = uint64(d.head.payload.len) + d.left
    if maxMessageBytes > 0:
      if size > uint64(max(maxMessageBytes - held, 0)): raise tooLarge(maxMessageBytes)
    elif size > uint64(maxFramePayload):
      raise newException(WsMessageTooLarge, "navi: WebSocket frame of " & $size &
        " bytes exceeds the " & $maxFramePayload & "-byte limit that applies without " &
        "maxMessageBytes; set that higher, or read the message with stream()")
  d.takeFrame(f)

proc nextPiece*(d: var WsDecoder, f: var Frame): bool =
  ## Like `next` for a client, but a frame over `maxPieceBytes` comes in pieces as it
  ## arrives, none of them larger than that, so that it may have any size. The pieces look
  ## like the fragments of a message: all but the first are continuations, and only the last
  ## can be final.
  if not d.readHeader(rejectMasked = true): return false
  if uint64(d.head.payload.len) + d.left <= uint64(maxPieceBytes): return d.takeFrame(f)
  if d.head.payload.len > 0:                     # `next` has begun with the frame: undo it
    d.left += uint64(d.head.payload.len)
    d.head.payload.add d.buf[d.pos .. ^1]
    d.buf = move(d.head.payload)
    d.pos = 0
  let n = int(min(d.left, uint64(min(d.buf.len - d.pos, maxPieceBytes))))
  if n == 0: return false
  d.head.payload = newStringOfCap(n)
  d.room = n
  d.take(n)
  f = Frame(fin: d.head.fin and d.left == 0, opcode: d.head.opcode,
            payload: move(d.head.payload))
  d.head.opcode = opContinuation
  d.inFrame = d.left > 0
  d.room = 0
  true

proc closePayload*(code: uint16, reason = ""): string =
  ## The 2-byte big-endian code followed by an optional UTF-8 reason.
  result = newString(2)
  result[0] = char((code shr 8) and 0xFF)
  result[1] = char(code and 0xFF)
  result.add reason

# --- message assembly + handshake helpers (pure; shared by every backend) ---

type
  WsMessageKind* = enum wmText, wmBinary, wmClose
  WsMessage* = object
    ## A received WebSocket message. `data` is the payload for text/binary and
    ## the (optional) reason for a close; `closeCode` is set for `wmClose`.
    kind*: WsMessageKind
    data*: string
    closeCode*: uint16

  WsReply* = enum wrNone, wrPong, wrCloseEcho   ## control frame the caller must send
  WsOutcome* = object
    ready*: bool             ## `message` is a complete message (or close)
    message*: WsMessage
    reply*: WsReply          ## a control frame to send back, with `replyPayload`
    replyPayload*: string

  WsAssembler* = object      ## reassembles fragmented messages across frames
    kind: WsMessageKind
    buf: string
    fragmented: bool         ## a data message is open (a fin=false frame started it)

proc isValidUtf8*(s: openArray[char]): bool =
  ## Strict UTF-8 well-formedness (RFC 3629): rejects overlong encodings, surrogate
  ## code points (U+D800..U+DFFF), values above U+10FFFF, and bad continuation bytes.
  ## Used to fail a text message or close reason that is not valid UTF-8 (RFC 6455 8.1),
  ## and to refuse to send one.
  ## Takes an `openArray` so the streaming scanner can validate a slice of a chunk
  ## in place, without copying it to join the bytes carried over from the last one.
  var i = 0
  while i < s.len:
    let b = uint8(s[i])
    template cont(k: int): bool =
      i + k < s.len and (uint8(s[i + k]) and 0xC0'u8) == 0x80'u8
    if b < 0x80'u8:
      inc i
      when not defined(js):                                   # ASCII goes by the word
        while i + 8 <= s.len:
          var word: uint64
          copyMem(addr word, unsafeAddr s[i], 8)
          if (word and 0x8080808080808080'u64) != 0: break
          i += 8
    elif b >= 0xC2'u8 and b <= 0xDF'u8:                       # 2-byte
      if not cont(1): return false
      i += 2
    elif b == 0xE0'u8:                                        # 3-byte, no overlong
      if i + 2 >= s.len or uint8(s[i+1]) < 0xA0'u8 or uint8(s[i+1]) > 0xBF'u8 or not cont(2):
        return false
      i += 3
    elif b >= 0xE1'u8 and b <= 0xEC'u8:
      if not cont(1) or not cont(2): return false
      i += 3
    elif b == 0xED'u8:                                        # 3-byte, exclude surrogates
      if i + 2 >= s.len or uint8(s[i+1]) < 0x80'u8 or uint8(s[i+1]) > 0x9F'u8 or not cont(2):
        return false
      i += 3
    elif b >= 0xEE'u8 and b <= 0xEF'u8:
      if not cont(1) or not cont(2): return false
      i += 3
    elif b == 0xF0'u8:                                        # 4-byte, no overlong
      if i + 3 >= s.len or uint8(s[i+1]) < 0x90'u8 or uint8(s[i+1]) > 0xBF'u8 or
         not cont(2) or not cont(3): return false
      i += 4
    elif b >= 0xF1'u8 and b <= 0xF3'u8:
      if not cont(1) or not cont(2) or not cont(3): return false
      i += 4
    elif b == 0xF4'u8:                                        # 4-byte, up to U+10FFFF
      if i + 3 >= s.len or uint8(s[i+1]) < 0x80'u8 or uint8(s[i+1]) > 0x8F'u8 or
         not cont(2) or not cont(3): return false
      i += 4
    else:                                                     # 0x80-0xC1, 0xF5-0xFF
      return false
  true

proc validCloseCode(code: uint16): bool =
  ## RFC 6455 7.4: close codes valid on the wire. 1004/1005/1006 and 1015 are
  ## reserved (never sent); 1000-1014 otherwise are registered, and 3000-4999 are
  ## for registered/private use. Matches Node `ws`'s isValidStatusCode.
  (code >= 1000'u16 and code <= 1014'u16 and code notin [1004'u16, 1005'u16, 1006'u16]) or
  (code >= 3000'u16 and code <= 4999'u16)

proc parseClose*(f: Frame): tuple[code: uint16, reason: string] =
  ## Validate a received close frame and split it into code and reason. A 1-byte
  ## body (RFC 6455 5.5.1), a code that must never appear on the wire (7.4), and a
  ## reason that is not valid UTF-8 (8.1) are protocol errors and raise
  ## `ValueError`; the caller fails the connection with `closeCodeFor`.
  ##
  ## RFC 6455 7.1.5: an absent status code surfaces as 1005 ("no status
  ## received"), not 1000, so a codeless close is distinguishable from an explicit
  ## normal closure. Shared by `offer` and the backends' streaming readers, so a
  ## close frame is read by the same rules whichever way you receive it.
  if f.payload.len == 1:
    raise newException(ValueError, "navi: WebSocket close frame with a 1-byte payload")
  result.code = closeNoStatus
  if f.payload.len >= 2:
    result.code = uint16((ord(f.payload[0]) shl 8) or ord(f.payload[1]))
    if not validCloseCode(result.code):
      raise newException(ValueError, "navi: invalid WebSocket close code " & $result.code)
  result.reason = if f.payload.len > 2: f.payload[2 .. ^1] else: ""
  if not isValidUtf8(result.reason):     # RFC 6455 8.1: the close reason must be valid UTF-8
    raise newException(WsInvalidUtf8, "navi: invalid UTF-8 in a WebSocket close reason")

const notText* = "navi: WebSocket text is not valid UTF-8; send other data as binary"

proc checkText*(data: openArray[char]) =
  ## Refuse to send text that is not valid UTF-8, on which the peer has to fail the
  ## connection (RFC 6455 8.1).
  if not isValidUtf8(data): raise newException(ValueError, notText)

proc checkClose*(code: uint16, reason: string) =
  ## Refuse to send a close frame that the peer has to take for a protocol error.
  if not validCloseCode(code):
    raise newException(ValueError, "navi: WebSocket close code " & $code &
      " must not be sent (RFC 6455 7.4)")
  if reason.len > 123:                   # with the code, what a control frame can hold
    raise newException(ValueError, "navi: WebSocket close reason over 123 bytes")
  if not isValidUtf8(reason):
    raise newException(ValueError, "navi: WebSocket close reason is not valid UTF-8")

proc closeCodeFor*(e: ref CatchableError): uint16 =
  ## What to tell the peer when `next` or `offer` has raised `e`.
  if e of WsMessageTooLarge: closeMessageTooBig
  elif e of WsInvalidUtf8: closeInvalidPayload
  else: closeProtocolError

proc invalidText*(): ref WsInvalidUtf8 =
  newException(WsInvalidUtf8, "navi: invalid UTF-8 in a WebSocket text message")

proc held*(a: WsAssembler): int = a.buf.len
  ## The size so far of the fragmented message that is under way.

proc handOver*(a: var WsAssembler, kind: var WsMessageKind, data: var string): bool =
  ## Give up the fragmented message that is under way, if there is one: its kind and what
  ## there is of it, for a caller that reads the rest in pieces.
  result = a.fragmented
  if result:
    kind = a.kind
    data = move(a.buf)
    a = WsAssembler()

proc offer*(a: var WsAssembler, f: sink Frame): WsOutcome =
  ## Feed one decoded frame. Handles fragmentation (text/binary + continuation)
  ## and the control frames: a ping asks for a pong, a close both yields a
  ## `wmClose` message and asks for a close echo. No I/O -- the caller sends any
  ## `reply` and surfaces `message` when `ready`.
  ##
  ## `f` is a `sink`: the frame's payload is *moved* through the assembler rather
  ## than copied, so the buffer the decoder allocated becomes the reassembly buffer
  ## and then the delivered `WsMessage.data` (an unfragmented message reaches the
  ## caller with no copy at all, #411). The caller must not read `f.payload` again
  ## afterwards -- pass `move(f)` from a reused frame variable, as the backends do,
  ## and let the next `WsDecoder.next` refill it.
  ##
  ## Nothing here limits the size of a message: `next` does, given what is `held`.
  template finishMessage() =
    ## Complete the reassembled data message. A text message must be valid UTF-8
    ## (RFC 6455 8.1); a binary message is delivered as-is.
    if a.kind == wmText and not isValidUtf8(a.buf):
      raise invalidText()
    result.ready = true
    result.message = WsMessage(kind: a.kind, data: move(a.buf))  # hand the buffer over
  case f.opcode
  of opPing:
    result.reply = wrPong
    result.replyPayload = move(f.payload)
  of opPong:
    discard
  of opClose:
    var (code, reason) = parseClose(f)   # 1-byte body, bad code, bad UTF-8: ValueError
    result.reply = wrCloseEcho
    result.replyPayload = move(f.payload)   # echoed verbatim; the frame is ours now
    result.ready = true
    result.message = WsMessage(kind: wmClose, closeCode: code, data: move(reason))
  of opText, opBinary:
    if a.fragmented:                # RFC 6455 5.4: a new data frame mid-fragmentation
      raise newException(ValueError, "navi: new WebSocket data frame during a fragmented message")
    a.kind = if f.opcode == opText: wmText else: wmBinary
    a.buf = move(f.payload)
    if f.fin:
      finishMessage()
    else:
      a.fragmented = true
  of opContinuation:
    if not a.fragmented:            # RFC 6455 5.4: continuation with no message in progress
      raise newException(ValueError, "navi: WebSocket continuation with no open message")
    a.buf.add f.payload
    if f.fin:
      a.fragmented = false
      finishMessage()

const wsHandshakeFields = ["host", "connection", "upgrade", "sec-websocket-key",
                           "sec-websocket-version", "sec-websocket-accept",
                           "proxy-authorization", "content-length", "transfer-encoding"]
  ## Fields `upgradeRequest` writes itself (plus the response-only accept). A
  ## caller-supplied copy is dropped rather than appended: a second Host or
  ## Connection line is a request-smuggling primitive, and a second
  ## Sec-WebSocket-Key would leave the server answering an accept the client
  ## cannot verify. `proxy-authorization` is there because a WebSocket always goes
  ## end to end (direct or through a tunnel), so the origin would be the one to
  ## receive it. A handshake has no body, so `content-length` and `transfer-encoding`
  ## would make the server take WebSocket frames for one. This mirrors what
  ## `wsExtraFields` drops for h2/h3.

proc upgradeRequest*(u: Url, key: string, extra: Headers): string =
  ## The client's HTTP/1.1 Upgrade request for `u` with Sec-WebSocket-Key `key`. Any
  ## caller field that collides with the handshake fields this builder emits is dropped.
  checkHandshake(u, extra)
  # Not `result`, which Nim never frees when the proc then raises.
  var head = "GET " & u.requestTarget & " HTTP/1.1\r\n" &
             "Host: " & u.authority & "\r\n" &
             "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
             "Sec-WebSocket-Key: " & key & "\r\n" &
             "Sec-WebSocket-Version: " & wsVersion & "\r\n"
  # With the caller's `Connection` field goes what it names, and what needs one: a proxy
  # could not tell that they are not for the server.
  let nominated = extra.nominated
  for (k, v) in extra.pairs:
    let name = k.toLowerAscii
    if name in wsHandshakeFields or name in connectionFields or name in nominated or
       name in ["te", "http2-settings"]: continue
    head.add(k & ": " & v & "\r\n")
  head.add("\r\n")
  head

type
  WsHandshakeError* = object of IOError
    ## The server answered the opening handshake with something other than a
    ## WebSocket, or selected a subprotocol or an extension that was not offered: its status
    ## and headers, for a caller that has to tell a 401 from a 404. The body, if any, is not
    ## read.
    status*: int
    headers*: Headers

proc rejected*(status: int, headers: Headers, how: string): ref WsHandshakeError =
  result = newException(WsHandshakeError, "navi: " & how)
  result.status = status
  result.headers = headers

proc listItems(headers: Headers, name: string): seq[string] =
  ## The elements of all the fields `name`, which are comma-separated lists.
  for value in headers.getAll(name):
    for part in value.split(','):
      let item = part.strip(chars = {' ', '\t'})
      if item.len > 0: result.add item

proc checkNegotiated*(offered: Headers, status: int, answer: Headers) =
  ## Refuse an answer to the handshake that selects what the client did not offer, or more
  ## than one subprotocol: the client has to fail the connection then (RFC 6455 4.1).
  let protocols = answer.listItems("sec-websocket-protocol")
  if protocols.len > 1 or
     (protocols.len == 1 and protocols[0] notin offered.listItems("sec-websocket-protocol")):
    raise rejected(status, answer,
      "websocket server selected a subprotocol that was not offered: " &
      protocols.join(", ").escape)
  proc name(extension: string): string = extension.split(';')[0].strip.toLowerAscii
  let known = offered.listItems("sec-websocket-extensions").mapIt(it.name)
  for extension in answer.listItems("sec-websocket-extensions"):
    if extension.name notin known:
      raise rejected(status, answer,
        "websocket server selected an extension that was not offered: " & extension.escape)

type WsHandshake* = object
  ## The head of an HTTP/1.1 handshake response.
  version*: string
  status*: int
  headers*: Headers

proc parseHandshake*(responseHead: string): WsHandshake =
  ## By the grammar of the h1 parser; raises `WsHandshakeError` for a head that breaks it.
  var held = ""
  try:
    var first = true
    for line in responseHead.split("\r\n"):
      if hasCtlChars(line):
        raise newException(ValueError, "h1: control character in a header line")
      if first: (result.version, result.status, _) = parseStatusLine(line)
      else: result.headers.addFieldLine(held, line)
      first = false
  except ValueError as e:
    raise rejected(0, initHeaders(), "invalid websocket handshake response: " & e.msg)

proc validate101*(answer: WsHandshake, key: string): bool =
  ## True when `answer` completes the opening handshake (RFC 6455 4.1): a 101 status, a
  ## Sec-WebSocket-Accept matching `key` (exactly one such field), an `Upgrade` field
  ## carrying the `websocket` token, and a `Connection` field carrying the `upgrade`
  ## token. All three field checks are case-insensitive.
  ##
  ## The Upgrade/Connection tokens are not decoration: without them a proxy or
  ## origin that answers 101 for some other protocol (or replays a cached
  ## response) would hand the client a stream it then parses as WebSocket frames.
  ##
  ## More than one accept field is a response-splitting tell: an intermediary (or a
  ## header-injecting origin) can prepend a matching copy to a response it did not compute.
  ## That fails the handshake even when one copy matches.
  proc has(name, token: string): bool =
    answer.headers.listItems(name).anyIt(cmpIgnoreCase(it, token) == 0)
  answer.version == "HTTP/1.1" and answer.status == 101 and
    answer.headers.getAll("sec-websocket-accept") == @[acceptFor(key)] and
    has("upgrade", "websocket") and has("connection", "upgrade")

const
  closeAbnormal* = 1006'u16
    ## RFC 6455 7.4.1: reserved, never sent on the wire. Surfaced locally when the
    ## transport ends without a close frame, so an abrupt EOF is distinguishable
    ## from a clean closure.

# --- incremental UTF-8 validation (for the streaming read path) ---

type
  WsUtf8Scanner* = object
    ## Validates a text message's UTF-8 as it arrives, chunk by chunk (RFC 6455
    ## 8.1), for a streaming reader that never holds the whole message. A code
    ## point split across two frames is carried here (at most 3 bytes) and checked
    ## once the rest lands; `midCodePoint` must be false when the message ends.
    ##
    ## The carry is a fixed array rather than a string so that scanning a chunk
    ## allocates nothing at all (the fourth byte is room for the one that completes
    ## a 4-byte sequence).
    carry: array[4, char]
    carryLen: int

proc midCodePoint*(v: WsUtf8Scanner): bool =
  ## True while the bytes seen so far end part-way through a code point.
  v.carryLen > 0

proc utf8SeqLen(b: uint8): int =
  ## How many bytes the code point started by lead byte `b` occupies. A byte that
  ## cannot lead (a continuation byte, or 0xC0/0xC1/0xF5-0xFF) reports 1, so it is
  ## validated -- and rejected -- immediately instead of being carried.
  if b < 0x80'u8: 1
  elif b >= 0xC2'u8 and b <= 0xDF'u8: 2
  elif b >= 0xE0'u8 and b <= 0xEF'u8: 3
  elif b >= 0xF0'u8 and b <= 0xF4'u8: 4
  else: 1

proc scanUtf8*(v: var WsUtf8Scanner, chunk: string): bool =
  ## Validate `chunk` as the continuation of a UTF-8 byte stream, holding back a
  ## trailing code point whose bytes have not all arrived. False once the stream is
  ## malformed (the caller must then fail the connection).
  ##
  ## The chunk is never copied: the carried bytes (at most three) are completed from
  ## the chunk's first bytes and validated on their own, and the rest of the chunk is
  ## validated in place from that offset.
  var start = 0
  if v.carryLen > 0:
    # Complete the carried sequence from the head of the chunk. `carry` always holds
    # the start of a 2-, 3- or 4-byte sequence (utf8SeqLen reports 1 for a byte that
    # cannot lead, and such a byte is never carried), so `want` is 2..4.
    let want = utf8SeqLen(uint8(v.carry[0]))
    let take = min(want - v.carryLen, chunk.len)
    for i in 0 ..< take:
      if (uint8(chunk[i]) and 0xC0'u8) != 0x80'u8: return false   # not to wait for the rest
      v.carry[v.carryLen] = chunk[i]
      inc v.carryLen
    start = take
    if v.carryLen < want:
      return true                        # still short: the whole chunk was carried
    if not isValidUtf8(v.carry.toOpenArray(0, want - 1)): return false
    v.carryLen = 0
  # Find the last sequence's lead byte by walking back over at most three
  # continuation bytes (10xxxxxx), and hold that sequence if it is still short. The
  # bytes before `start` completed a code point, so the walk never reaches them.
  var j = chunk.len
  while j > start and chunk.len - j < 3 and (uint8(chunk[j - 1]) and 0xC0'u8) == 0x80'u8:
    dec j
  var stop = chunk.len                   # exclusive end of the part validated now
  if j > start and utf8SeqLen(uint8(chunk[j - 1])) > chunk.len - (j - 1):
    stop = j - 1
    v.carryLen = chunk.len - stop        # at most three bytes: a 4-byte tail is whole
    for i in 0 ..< v.carryLen: v.carry[i] = chunk[stop + i]
  if stop <= start: return true
  isValidUtf8(chunk.toOpenArray(start, stop - 1))

# --- a message sent in fragments ---

type
  WsFragmenter* = object
    ## The frames of a message that is sent as it is produced: any number of `fragment`s
    ## and then `last`. Both raise `ValueError` for text that is not UTF-8, which a
    ## fragment may cut in the middle of a code point.
    binary*: bool
    started: bool
    utf8: WsUtf8Scanner

proc next(m: var WsFragmenter, data: string, fin: bool): string =
  let opcode = if m.started: opContinuation elif m.binary: opBinary else: opText
  m.started = true
  encodeFrame(opcode, data, fin = fin)

proc fragment*(m: var WsFragmenter, data: string): string =
  ## The frame that carries `data`.
  if not m.binary:
    var utf8 = m.utf8                    # which stays as it is when `data` is refused
    if not utf8.scanUtf8(data): raise newException(ValueError, notText)
    m.utf8 = utf8
  m.next(data, fin = false)

proc last*(m: var WsFragmenter): string =
  ## The empty frame that ends the message.
  if m.utf8.midCodePoint: raise newException(ValueError, notText)
  m.next("", fin = true)
