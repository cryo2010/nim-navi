## Transparent response-body decompression.
##
## Binds the stable decode ABIs of the system codec libraries directly (no Nim
## package dependency): zlib for gzip/deflate, libbrotlidec for brotli, and
## libzstd for zstd. Only decompression is bound; navi decodes response bodies,
## it does not compress requests. zlib is present everywhere; brotli and zstd
## are loaded lazily, so `br`/`zstd` decoding requires libbrotlidec/libzstd at
## runtime (advertised in Accept-Encoding regardless).

import std/[algorithm, strutils, dynlib]
import ./headers, ./request, ./response

when defined(windows):
  const zlibDll = "zlib1.dll"
elif defined(macosx):
  const zlibDll = "libz.1.dylib"
else:
  const zlibDll = "libz.so.1"

type
  ZStream {.pure.} = object
    nextIn: ptr uint8
    availIn: cuint
    totalIn: culong
    nextOut: ptr uint8
    availOut: cuint
    totalOut: culong
    msg: cstring
    state: pointer
    zalloc: pointer
    zfree: pointer
    opaque: pointer
    dataType: cint
    adler: culong
    reserved: culong

const
  zNoFlush = cint(0)
  zOk = cint(0)
  zStreamEnd = cint(1)
  # Non-fatal: inflate could make no progress at all. Returned when a drain call
  # (see decodeZlib) finds the codec holding neither pending output nor input.
  zBufError = cint(-5)
  # windowBits: +32 auto-detects a gzip or zlib header; -15 is raw deflate.
  wbAuto = cint(15 + 32)
  wbRaw = cint(-15)

proc inflateInit2(strm: ptr ZStream, windowBits: cint, version: cstring,
                  streamSize: cint): cint
  {.cdecl, importc: "inflateInit2_", dynlib: zlibDll.}
proc inflate(strm: ptr ZStream, flush: cint): cint
  {.cdecl, importc: "inflate", dynlib: zlibDll.}
proc inflateEnd(strm: ptr ZStream): cint
  {.cdecl, importc: "inflateEnd", dynlib: zlibDll.}
proc inflateReset(strm: ptr ZStream): cint
  {.cdecl, importc: "inflateReset", dynlib: zlibDll.}

proc addBytes(dst: var string, src: string, n: int) {.inline.} =
  ## Append the first `n` bytes of `src` to `dst` in place, no intermediate slice.
  if n <= 0: return
  let old = dst.len
  dst.setLen(old + n)
  copyMem(addr dst[old], unsafeAddr src[0], n)

# --- brotli (libbrotlidec), streaming decode ---
when defined(windows):
  const brotliDll = "brotlidec.dll"
elif defined(macosx):
  const brotliDll = "libbrotlidec.1.dylib"
else:
  const brotliDll = "libbrotlidec.so.1"

type BrotliState = pointer

# Loaded on first use (see loadBrotli), not at process startup, so a program
# that never receives a `br` body runs without libbrotlidec installed.
type
  BrotliCreateFn = proc(a, b, c: pointer): BrotliState {.cdecl, gcsafe, raises: [].}
  BrotliDestroyFn = proc(s: BrotliState) {.cdecl, gcsafe, raises: [].}
  BrotliStreamFn = proc(s: BrotliState, availIn: var csize_t, nextIn: var ptr uint8,
                        availOut: var csize_t, nextOut: var ptr uint8,
                        totalOut: pointer): cint {.cdecl, gcsafe, raises: [].}

var
  brotliCreate {.threadvar.}: BrotliCreateFn
  brotliDestroy {.threadvar.}: BrotliDestroyFn
  brotliStream {.threadvar.}: BrotliStreamFn

proc loadCodec(dll: string): LibHandle =
  ## Load `dll` by name, falling back to common absolute locations. On macOS the
  ## Homebrew lib dir is not on the loader's default search path, and `nim c -r`
  ## drops DYLD_* under SIP, so a bare-name load fails there; try those dirs
  ## directly (which also lets the lib resolve its own @rpath dependencies).
  ## Harmless on other platforms: the paths simply do not exist.
  result = loadLib(dll)
  when defined(macosx):
    if result == nil: result = loadLib("/opt/homebrew/lib/" & dll)
    if result == nil: result = loadLib("/usr/local/lib/" & dll)
  when defined(windows):
    # Windows builds disagree on the `lib` prefix: vcpkg ships brotlidec.dll and
    # zstd.dll, MSYS2/mingw ships libbrotlidec.dll and libzstd.dll. Try the other
    # spelling so either toolchain's DLLs are found under one build.
    if result == nil:
      let alt = if dll.startsWith("lib"): dll[3 .. ^1] else: "lib" & dll
      result = loadLib(alt)

proc loadBrotli() =
  ## Resolve libbrotlidec's decode symbols on first use. Raises a clear error if
  ## the library is not present (rather than crashing the whole process at start,
  ## which an eager `dynlib` pragma would).
  {.cast(gcsafe).}:      # per-thread fn pointers (threadvar): resolved once per thread
    if brotliCreate != nil: return
    let lib = loadCodec(brotliDll)
    if lib == nil:
      raise newException(ValueError, "navi: decoding a 'br' response needs " &
        brotliDll & " (install brotli), which could not be loaded")
    brotliCreate = cast[BrotliCreateFn](lib.symAddr("BrotliDecoderCreateInstance"))
    brotliDestroy = cast[BrotliDestroyFn](lib.symAddr("BrotliDecoderDestroyInstance"))
    brotliStream = cast[BrotliStreamFn](lib.symAddr("BrotliDecoderDecompressStream"))
    if brotliCreate == nil or brotliDestroy == nil or brotliStream == nil:
      raise newException(ValueError, "navi: " & brotliDll & " lacks expected symbols")

const
  brSuccess = cint(1)
  brNeedOutput = cint(3)

# --- zstd (libzstd), streaming decode ---
when defined(windows):
  const zstdDll = "libzstd.dll"
elif defined(macosx):
  const zstdDll = "libzstd.1.dylib"
else:
  const zstdDll = "libzstd.so.1"

type
  ZstdDStream = pointer
  ZstdBuffer {.pure.} = object       ## layout matches ZSTD_inBuffer / ZSTD_outBuffer
    buf: pointer
    size: csize_t
    pos: csize_t

# Loaded on first use (see loadZstd), not at process startup.
type
  ZstdCreateFn = proc(): ZstdDStream {.cdecl, gcsafe, raises: [].}
  ZstdFreeFn = proc(s: ZstdDStream): csize_t {.cdecl, gcsafe, raises: [].}
  ZstdStreamFn = proc(s: ZstdDStream, output: var ZstdBuffer,
                      input: var ZstdBuffer): csize_t {.cdecl, gcsafe, raises: [].}
  ZstdIsErrorFn = proc(code: csize_t): cuint {.cdecl, gcsafe, raises: [].}

var
  zstdCreate {.threadvar.}: ZstdCreateFn
  zstdFree {.threadvar.}: ZstdFreeFn
  zstdStream {.threadvar.}: ZstdStreamFn
  zstdIsError {.threadvar.}: ZstdIsErrorFn

proc loadZstd() =
  ## Resolve libzstd's decode symbols on first use; a clear error if absent.
  {.cast(gcsafe).}:      # per-thread fn pointers (threadvar): resolved once per thread
    if zstdCreate != nil: return
    let lib = loadCodec(zstdDll)
    if lib == nil:
      raise newException(ValueError, "navi: decoding a 'zstd' response needs " &
        zstdDll & " (install zstd), which could not be loaded")
    zstdCreate = cast[ZstdCreateFn](lib.symAddr("ZSTD_createDStream"))
    zstdFree = cast[ZstdFreeFn](lib.symAddr("ZSTD_freeDStream"))
    zstdStream = cast[ZstdStreamFn](lib.symAddr("ZSTD_decompressStream"))
    zstdIsError = cast[ZstdIsErrorFn](lib.symAddr("ZSTD_isError"))
    if zstdCreate == nil or zstdFree == nil or zstdStream == nil or zstdIsError == nil:
      raise newException(ValueError, "navi: " & zstdDll & " lacks expected symbols")

# --- incremental (streaming) decoding ---
#
# A StreamDecoder keeps the codec state alive across chunks, so a response body
# is decoded as it arrives instead of only once fully buffered. The C resources
# are released by `=destroy` (there is no end-of-stream callback on a BodySink),
# so a truncated stream still frees cleanly.
#
# A few hundred bytes can decode to gigabytes, so the input is never expanded in one go:
# `step` decodes a bounded amount, and the caller hands that on, looks at its limits and
# gives others a turn before the next one. What is left of the input waits in the decoder.
#
# Concatenation policy. gzip (RFC 1952) and zstd (RFC 8878 4) bodies may be several
# members/frames back to back, and every one of them is part of the body: the decoder
# resets at each boundary and keeps going while input remains, as curl and Go do.
# brotli has no such framing, so a `br` body is exactly one stream and anything after
# it is trailing data. Trailing bytes after the last member are never silently
# dropped: bytes that cannot start another member fail the decode with "malformed
# compressed body", and a trailing fragment that ends mid-member leaves the decoder
# in `dsMidMember`, which `streamComplete` reports as a truncated body. That is at
# least as strict as curl, which rejects trailing non-gzip bytes.

type
  DecoderKind = enum dkZlib, dkBrotli, dkZstd
  DecoderState = enum
    ## Lifecycle of a streaming decoder, tracked as one explicit state instead of
    ## the former (everFed, atEnd, done) bool trio whose valid combinations were
    ## implicit. It advances one way: dsIdle -> {dsMidMember | dsAtBoundary} while
    ## input flows, then dsDone once the stream terminates for good.
    dsIdle       ## no non-empty chunk decoded yet (the decoder was never fed)
    dsMidMember  ## the last update stopped mid-member (more input expected); a
                 ## stream ending here is truncated
    dsAtBoundary ## the last update ended exactly at a clean stream boundary
                 ## (Z_STREAM_END at a gzip member edge, or a completed zstd
                 ## frame). More members/frames may follow; a stream ending here
                 ## is complete
    dsDone       ## a terminal stream boundary was reached (brotli success); no more
                 ## input is decoded. Also a clean end, so a stream ending here is
                 ## complete
  StreamDecoderObj = object
    state: DecoderState      ## lifecycle position (see DecoderState)
    input: string            ## the compressed bytes being decoded, from `at` on
    at: int
    full: bool               ## the codec filled all the room it had, so it may be holding
                             ## output back even without more input
    scratch: string          ## reused decode-output buffer (grown once, not per chunk)
    lastOut: int             ## size of the previous decode output, to pre-reserve the
                             ## next one and avoid growing it from empty every chunk
    barren: int              ## input used up since the last output
    unsure: bool             ## a `deflate` body that has yet to show its first two
                             ## bytes, which tell zlib from raw; see `isWrapped`
    case kind: DecoderKind
    of dkZlib: zs: ZStream
    of dkBrotli: brs: BrotliState
    of dkZstd: zds: ZstdDStream
  StreamDecoder* = ref StreamDecoderObj

const decodeStepSize* = 64 * 1024
  ## Most plaintext to decode before the caller gets it.

const
  decodeScratchSize = 16384
  maxStepInput = 64 * 1024
    ## Most input to take in one step. Usually its output ends a step, but input can also
    ## decode to nothing: empty blocks, empty members of a gzip body.
  maxBarren = 16 * 1024 * 1024
    ## Most input to take that decodes to nothing: headers without end, or empty blocks. No
    ## cap on the plaintext would ever stop it.

proc `=destroy`(d: var StreamDecoderObj) =
  # A custom `=destroy` suppresses the compiler's field destruction, so the managed
  # strings must be freed explicitly or they leak (one buffer per decoder).
  `=destroy`(d.scratch)
  `=destroy`(d.input)
  case d.kind
  of dkZlib: discard inflateEnd(addr d.zs)
  of dkBrotli: (if d.brs != nil: brotliDestroy(d.brs))
  of dkZstd: (if d.zds != nil: discard zstdFree(d.zds))

proc startZlib(d: StreamDecoder, windowBits: cint) =
  if inflateInit2(addr d.zs, windowBits, "1", cint(sizeof(ZStream))) != zOk:
    raise newException(ValueError, "navi: zlib inflateInit failed")

proc isWrapped(first, second: char): bool =
  ## Whether a body that starts like this has a zlib (RFC 1950 2.2) or gzip header. The
  ## first byte of a raw deflate body never has the 8 of a zlib header in its low half: a
  ## stored block, with a bit set in the padding, which encoders leave zero.
  let (a, b) = (int(first), int(second))
  (a and 0x0F) == 8 and a shr 4 <= 7 and (a shl 8 or b) mod 31 == 0 or
    a == 0x1F and b == 0x8B

proc feed(d: StreamDecoder, input: sink string) =
  ## Add compressed input, to be decoded by `step`. Trailing data is dropped.
  if input.len == 0 or d.state == dsDone: return
  d.state = dsMidMember
  if d.at < d.input.len: d.input = d.input.substr(d.at) & input
  else: d.input = input
  d.at = 0

proc pending(d: StreamDecoder): bool =
  ## Whether `step` has something to work on.
  let left = d.input.len - d.at
  d.state != dsDone and (d.full or left > (if d.unsure: 1 else: 0))

proc nextIn(d: StreamDecoder): ptr uint8 =
  if d.at < d.input.len: cast[ptr uint8](addr d.input[d.at]) else: nil

proc decodeZlib(d: StreamDecoder, room, take: int): int =
  ## Decode into the first `room` bytes of `scratch`, from the next `take` bytes of input.
  ## Returns the size of the output. Likewise for the other codecs.
  d.zs.nextIn = d.nextIn
  d.zs.availIn = cuint(take)
  d.zs.nextOut = cast[ptr uint8](addr d.scratch[0])
  d.zs.availOut = cuint(room)
  let ret = inflate(addr d.zs, zNoFlush)
  d.at += take - int(d.zs.availIn)
  # Input drained AND the codec had room left over: it is holding nothing back, more
  # input is expected (the state stays dsMidMember). A call that filled the room exactly
  # proves nothing -- zlib pulls input into its bit buffer, so availIn can hit 0 with a
  # match still half written -- and zlib's contract is to keep calling inflate while
  # avail_out comes back 0. Stopping there dropped the tail of a body (and with it
  # Z_STREAM_END), reporting a valid body as truncated (#405).
  d.full = d.zs.availOut == 0
  if ret == zBufError and d.zs.availIn == 0:
    # Nothing was left to flush: zlib's "no progress possible", which is not an error,
    # just the end of what this input yields.
    d.full = false
    return 0
  if ret != zOk and ret != zStreamEnd:
    raise newException(ValueError, "navi: malformed compressed body")
  if ret == zStreamEnd:
    # Multi-member gzip (RFC 1952): reset and decode any following member rather
    # than latching `done`. A member can end exactly on a chunk boundary
    # (availIn == 0); the next member (if any) then arrives in a later chunk and
    # the reset state decodes it, instead of being silently truncated.
    if inflateReset(addr d.zs) != zOk:
      raise newException(ValueError, "navi: zlib inflateReset failed")
    d.full = false
    if d.at == d.input.len: d.state = dsAtBoundary   # ended exactly at a member boundary
  room - int(d.zs.availOut)

proc decodeBrotli(d: StreamDecoder, room, take: int): int =
  var availIn = csize_t(take)
  var nextIn = d.nextIn
  var availOut = csize_t(room)
  var nextOut = cast[ptr uint8](addr d.scratch[0])
  let r = brotliStream(d.brs, availIn, nextIn, availOut, nextOut, nil)
  if r < brSuccess: raise newException(ValueError, "navi: malformed brotli body")
  d.full = r == brNeedOutput
  if r == brSuccess: d.state = dsDone
  d.at += take - int(availIn)
  room - int(availOut)

proc decodeZstd(d: StreamDecoder, room, take: int): int =
  d.state = dsMidMember                        # inside a frame until this step completes it
  var inb = ZstdBuffer(buf: d.nextIn, size: csize_t(take), pos: 0)
  var outb = ZstdBuffer(buf: cast[typeof(ZstdBuffer().buf)](addr d.scratch[0]),
                        size: csize_t(room), pos: 0)
  let r = zstdStream(d.zds, outb, inb)
  if zstdIsError(r) != 0:
    raise newException(ValueError, "navi: malformed zstd body")
  d.at += int(inb.pos)
  result = int(outb.pos)
  # Only a call that returned with output room left proves the flush is done; r == 0
  # is a fully flushed frame, so it never leaves anything pending. Otherwise libzstd may
  # still be holding part of a frame, which must not be dropped (#405).
  d.full = r != 0 and result == room
  if inb.pos == 0 and result == 0:
    # No progress, although there is input. That cannot happen with a working libzstd, but
    # a peer must not be able to spin the decode loop forever if it ever did. Drop the
    # rest, so that the body is reported as truncated rather than silently short.
    d.at = d.input.len
  elif r == 0:
    # A zstd body may be several concatenated frames (RFC 8878 4), exactly like a
    # multi-member gzip body. A completed frame is a clean boundary, not the end of
    # the body: libzstd starts the next frame on the same DStream, so keep decoding
    # while input remains instead of latching `done` and dropping every later frame.
    d.state = dsAtBoundary

proc step(d: StreamDecoder): string =
  ## Decode on, up to `decodeStepSize` bytes of plaintext. "" says only that there is none
  ## yet; see `pending`.
  if d.unsure and d.pending:
    d.unsure = false
    d.startZlib(if isWrapped(d.input[0], d.input[1]): wbAuto else: wbRaw)
  # Not `result`, which Nim never frees when the proc then raises.
  var plain = newStringOfCap(min(decodeStepSize, max(decodeScratchSize, d.lastOut)))
  var left = maxStepInput
  while d.pending and plain.len < decodeStepSize and left > 0:
    let room = min(d.scratch.len, decodeStepSize - plain.len)
    let take = min(d.input.len - d.at, left)
    let before = d.at
    let produced = case d.kind
                   of dkZlib: d.decodeZlib(room, take)
                   of dkBrotli: d.decodeBrotli(room, take)
                   of dkZstd: d.decodeZstd(room, take)
    left -= d.at - before
    d.barren = if produced > 0: 0 else: d.barren + d.at - before
    if d.barren > maxBarren:
      raise newException(ValueError, "navi: compressed body without content")
    plain.addBytes(d.scratch, produced)
  if not d.pending and not d.unsure:
    d.input = ""
    d.at = 0
  d.lastOut = plain.len
  plain

proc newStreamDecoder(encoding: string): StreamDecoder =
  ## A decoder for `encoding`, one of those in `codingsToUndo`.
  case encoding.strip.toLowerAscii
  of "gzip", "x-gzip":
    let d = StreamDecoder(kind: dkZlib, scratch: newString(decodeScratchSize))
    d.startZlib(wbAuto)                # wbAuto detects gzip or zlib-wrapped deflate
    d
  of "deflate":
    # Officially zlib-wrapped, but some servers send raw (headerless) deflate, which
    # wbAuto cannot detect.
    StreamDecoder(kind: dkZlib, scratch: newString(decodeScratchSize), unsure: true)
  of "br":
    loadBrotli()                       # resolve the lazily-bound symbols first
    let s = brotliCreate(nil, nil, nil)
    if s == nil: raise newException(ValueError, "navi: brotli init failed")
    StreamDecoder(kind: dkBrotli, brs: s, scratch: newString(decodeScratchSize))
  of "zstd":
    loadZstd()
    let s = zstdCreate()
    if s == nil: raise newException(ValueError, "navi: zstd init failed")
    StreamDecoder(kind: dkZstd, zds: s, scratch: newString(decodeScratchSize))
  else:
    nil

const maxCodings = 5
  ## Most codings to undo for one body, as in curl. More are an attack: each multiplies the
  ## work that a few bytes can cause.

proc codingsToUndo(encoding: string): seq[string] =
  ## The codings that a Content-Encoding names, the last one applied first (RFC 9110 8.4).
  ## None if there is nothing to undo, or if any is one we cannot decode.
  for part in encoding.split(','):
    let e = part.strip.toLowerAscii
    if e.len == 0 or e == "identity": continue
    if e notin ["gzip", "x-gzip", "deflate", "br", "zstd"]: return @[]
    result.add e
  if result.len > maxCodings:
    raise newException(ValueError,
      "navi: more than " & $maxCodings & " content codings on one response")
  result.reverse()

type CappedDecoder* = object
  ## The decode-and-size-cap dance the engine repeats at every streamed-body read:
  ## pick the decoder once the content-encoding is known, decode each raw chunk step by
  ## step, and abort when the decoded total passes the cap. Collapsing it into one type
  ## keeps the several body-read sites from drifting:
  ##
  ##   cd.feed(raw, encoding)
  ##   while cd.pending: consume cd.step()    # with a look at the limits in between
  layers: seq[StreamDecoder]
                        ## one for each coding, in the order of decoding: what one step of
                        ## a layer yields is the input of the next
  raw: string           ## input that is passed on as it is, if there are no layers
  under: bool           ## `step` was called since the last `feed`
  ready: bool           ## the decoder has been chosen (once the headers are in)
  seen: int             ## decoded bytes so far, for the cap
  cap: int              ## max decoded bytes; 0 disables
  decompress: bool      ## whether to build a decoder at all

proc initCappedDecoder*(decompress: bool, cap: int): CappedDecoder =
  CappedDecoder(decompress: decompress, cap: cap)

proc take(cd: var CappedDecoder, raw: sink string, encoding: string) =
  ## `feed`. `raw` is a sink so the identity (no-decoder) path moves it straight through
  ## with no copy.
  if raw.len == 0: return
  if not cd.ready:
    if cd.decompress:
      for coding in codingsToUndo(encoding): cd.layers.add newStreamDecoder(coding)
    cd.ready = true
  cd.under = false
  if cd.layers.len > 0: cd.layers[0].feed(raw)
  else: cd.raw = raw

template feed*(cd: CappedDecoder, raw: string, encoding: untyped) =
  ## Take one raw body chunk, for `step` to decode. Only when nothing is `pending`.
  ## `encoding` is evaluated for the first chunk only, which spares the others a look at
  ## the headers.
  take(cd, raw, if cd.ready: "" else: encoding)

proc pending*(cd: CappedDecoder): bool =
  ## Whether `step` has something to work on. If not, it is time for the next chunk.
  for layer in cd.layers:
    if layer.pending: return true
  cd.raw.len > 0

proc expanding*(cd: CappedDecoder): bool = cd.under and cd.pending
  ## Whether the last `step` left some of its input for the next. No read of the
  ## connection comes in between, so the caller has to see to its limits itself, and to
  ## the others that wait for a turn.

proc step*(cd: var CappedDecoder): string =
  ## The next piece of the decoded body, or "" if there is none yet. Raises
  ## ResponseTooLargeError once the decoded total passes the cap.
  cd.under = true
  # Not `result`, which Nim never frees when the proc then raises.
  var decoded = move cd.raw
  # What is nearest to the plaintext goes first, so that a layer gets new input only once
  # it has used up what it had.
  for i in countdown(cd.layers.high, 0):
    if cd.layers[i].pending:
      decoded = cd.layers[i].step()
      if i < cd.layers.high:
        cd.layers[i + 1].feed(move decoded)
        decoded = ""
      break
  cd.seen += decoded.len
  if cd.cap > 0 and cd.seen > cd.cap:
    raise newException(ResponseTooLargeError,
      "navi: response exceeded maxResponseBytes")
  decoded

const truncatedBodyErr* =
  "navi: compressed response body truncated (stream ended mid-decode)"

proc streamComplete*(cd: CappedDecoder): bool =
  ## Whether the body ended at a clean decode boundary. False means a compressed
  ## stream was cut short mid-member, so the caller should raise `truncatedBodyErr`
  ## rather than deliver a partial body as complete. An identity body, or one that
  ## was empty, is complete.
  for layer in cd.layers:
    if layer.state == dsMidMember: return false
  true

proc markDecoded*(resp: var Response) =
  resp.headers.del("content-encoding")
  resp.headers["content-length"] = $resp.body.len

proc markStreamDecoded*(resp: var Response) =
  ## Mark a response whose body was ALREADY decoded downstream (the async h2 mux
  ## decodes per-sid via its `CappedDecoder` before buffering) as decoded, so a later
  ## `decodeBody` does not try to inflate an already-plaintext body. If the
  ## Content-Encoding is one we can decode, drop it and set Content-Length
  ## to the body length -- exactly the header rewrite `decodeBody` performs after it
  ## decodes -- so the two paths leave identical headers. An unknown
  ## encoding is left untouched (the mux did not decode it either), and so is a response
  ## without content: see `decodeBody`.
  if resp.body.len > 0 and codingsToUndo(resp.headers.contentEncoding).len > 0:
    resp.markDecoded()

template decodeBody*(resp: var Response, opts: NaviConfigBase, pause: untyped) =
  ## Decompress the body in place per Content-Encoding, then drop the headers that
  ## described the encoded form. Handles a stacked encoding (e.g. `gzip, br`) by
  ## decoding in reverse of the applied order. No-op when
  ## decompression is disabled, the encoding is identity, or any layer is one we
  ## cannot decode (the body is then left untouched, header intact). The same goes for a
  ## response without content: a HEAD or a 304 describes the content that a GET would get.
  ## `pause` runs between steps, so that others get a turn while a large body is decoded.
  ##
  ## There is deliberately no second, buffered implementation of each codec. Keeping
  ## one meant every rule had to be written twice -- multi-member gzip and multi-frame
  ## zstd, the raw-deflate fallback, what counts as malformed, when the size cap
  ## fires -- and the two copies drifted: the buffered decoder handled concatenated
  ## zstd frames while the streaming one silently dropped everything after the first,
  ## so the same bytes gave different answers depending on how they were fetched.
  ## Now a buffered fetch is just a streamed one with a single chunk. That goes for the
  ## size cap and for a body that ends mid-member, too.
  block:
    let encoding = resp.headers.contentEncoding
    if opts.wantsDecompress and resp.body.len > 0 and codingsToUndo(encoding).len > 0:
      var cd = initCappedDecoder(true, opts.maxResponseBytes)
      cd.feed(move resp.body, encoding)
      while cd.pending:
        resp.body.add cd.step()
        if cd.expanding: pause
      if not cd.streamComplete: raise newException(IOError, truncatedBodyErr)
      resp.markDecoded()

proc decodeBody*(resp: var Response, opts: NaviConfigBase) =
  resp.decodeBody(opts): discard
