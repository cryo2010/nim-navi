## Transparent response-body decompression.
##
## Binds the stable decode ABIs of the system codec libraries directly (no Nim
## package dependency): zlib for gzip/deflate, libbrotlidec for brotli, and
## libzstd for zstd. Only decompression is bound; navi decodes response bodies,
## it does not compress requests. zlib is present everywhere; brotli and zstd
## are loaded lazily, so `br`/`zstd` decoding requires libbrotlidec/libzstd at
## runtime (advertised in Accept-Encoding regardless).

import std/[strutils, dynlib]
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
  # (see updateZlib) finds the codec holding neither pending output nor input.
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
    scratch: string          ## reused decode-output buffer (grown once, not per chunk)
    lastOut: int             ## size of the previous decode output, to pre-reserve the
                             ## next one and avoid growing it from empty every chunk
    allowRawRetry: bool      ## a `deflate` decoder may fall back to raw (headerless)
                             ## deflate if the auto-detecting decoder fails on chunk 1
    triedRaw: bool           ## already switched to raw window bits (retry only once)
    case kind: DecoderKind
    of dkZlib: zs: ZStream
    of dkBrotli: brs: BrotliState
    of dkZstd: zds: ZstdDStream
  StreamDecoder* = ref StreamDecoderObj

const decodeScratchSize = 16384

proc `=destroy`(d: var StreamDecoderObj) =
  # A custom `=destroy` suppresses the compiler's field destruction, so the managed
  # `scratch` string must be freed explicitly or it leaks (one buffer per decoder).
  `=destroy`(d.scratch)
  case d.kind
  of dkZlib: discard inflateEnd(addr d.zs)
  of dkBrotli: (if d.brs != nil: brotliDestroy(d.brs))
  of dkZstd: (if d.zds != nil: discard zstdFree(d.zds))

proc newZlibDecoder(windowBits: cint, allowRawRetry = false): StreamDecoder =
  result = StreamDecoder(kind: dkZlib, scratch: newString(decodeScratchSize),
                         allowRawRetry: allowRawRetry)
  if inflateInit2(addr result.zs, windowBits, "1", cint(sizeof(ZStream))) != zOk:
    raise newException(ValueError, "navi: zlib inflateInit failed")

proc emitScratch(d: StreamDecoder, result: var string, produced, capRemaining: int) {.inline.} =
  ## Shared per-iteration output step for every codec: append the `produced` bytes
  ## the codec just wrote into `d.scratch`, then enforce the per-chunk output cap.
  ## Raises ResponseTooLargeError before the whole chunk is materialized so one
  ## highly-compressible chunk cannot blow past the budget.
  result.addBytes(d.scratch, produced)
  if capRemaining >= 0 and result.len > capRemaining:  # bound peak output per chunk
    raise newException(ResponseTooLargeError, "navi: response exceeded maxResponseBytes")

template decodeLoop(d: StreamDecoder, input: openArray[byte], capRemaining: int,
                    step: untyped): string =
  ## Template-method wrapper shared by every streaming codec updater. It supplies
  ## the scaffolding common to all three -- the done/empty guard, the dsMidMember
  ## transition, the `d.lastOut`-primed result buffer, the decode `while` loop, and
  ## the final `d.lastOut` record -- and injects the codec-specific `step` as the
  ## loop body. Inside `step`, `result`, `d`, `input` and `capRemaining` are in
  ## scope; a step calls `emitScratch` to flush + cap its output and `break`s (or
  ## sets `d.state`) at its own boundaries. The per-codec decode logic stays intact;
  ## only the identical wrapper is unified.
  block:
    var res: string
    if d.state != dsDone and input.len != 0:
      d.state = dsMidMember
      res = newStringOfCap(max(decodeScratchSize, d.lastOut))
      template result: var string = res      # let `step` write via `result`
      while true:
        step
      d.lastOut = res.len
    res

proc updateZlib(d: StreamDecoder, input: openArray[byte], capRemaining: int): string =
  # `input` is a contiguous, GC-owned buffer that is stable for this synchronous
  # call, so point the FFI straight at it -- no throwaway copy.
  let isFirst = d.state == dsIdle
  if d.state != dsDone and input.len != 0:
    d.zs.nextIn = cast[ptr uint8](unsafeAddr input[0])
    d.zs.availIn = cuint(input.len)
  decodeLoop(d, input, capRemaining):
    d.zs.nextOut = cast[ptr uint8](addr d.scratch[0])
    d.zs.availOut = cuint(d.scratch.len)
    let ret = inflate(addr d.zs, zNoFlush)
    if ret == zBufError and d.zs.availIn == 0:
      # The drain call below found nothing left to flush: zlib's "no progress
      # possible", which is not an error, just the end of what this chunk yields.
      break
    if ret != zOk and ret != zStreamEnd:
      if d.allowRawRetry and isFirst and not d.triedRaw and result.len == 0:
        # A raw (headerless) deflate body fails under the header-detecting decoder.
        # Reinit for raw deflate and retry this (first) chunk once. Matches the
        # buffered path's wbAuto -> wbRaw fallback (see decodeBody).
        d.triedRaw = true
        discard inflateEnd(addr d.zs)
        d.zs = ZStream()
        if inflateInit2(addr d.zs, wbRaw, "1", cint(sizeof(ZStream))) != zOk:
          raise newException(ValueError, "navi: zlib inflateInit failed")
        d.zs.nextIn = cast[ptr uint8](unsafeAddr input[0])
        d.zs.availIn = cuint(input.len)
        continue
      raise newException(ValueError, "navi: malformed compressed body")
    emitScratch(d, result, d.scratch.len - int(d.zs.availOut), capRemaining)
    if ret == zStreamEnd:
      # Multi-member gzip (RFC 1952): reset and decode any following member rather
      # than latching `done`. A member can end exactly on a chunk boundary
      # (availIn == 0); the next member (if any) then arrives in a later chunk and
      # the reset state decodes it, instead of being silently truncated.
      if inflateReset(addr d.zs) != zOk:
        raise newException(ValueError, "navi: zlib inflateReset failed")
      if d.zs.availIn == 0:
        d.state = dsAtBoundary                 # ended exactly at a member boundary
        break
      continue
    if d.zs.availIn == 0 and d.zs.availOut != 0:
      # Input drained AND the codec had room left over, so it is holding nothing
      # back: more input is expected (the state stays dsMidMember). A call that
      # filled the scratch exactly proves nothing -- zlib pulls input into its bit
      # buffer, so availIn can hit 0 with a match still half written -- and zlib's
      # contract is to keep calling inflate while avail_out comes back 0. Stopping
      # there dropped the tail of a body (and with it Z_STREAM_END), reporting a
      # valid body as truncated (#405). Looping cannot spin: an iteration that
      # produces less than a full scratch leaves availOut != 0 and breaks here, and
      # one that produces nothing at all returns zBufError above.
      break

proc updateBrotli(d: StreamDecoder, input: openArray[byte], capRemaining: int): string =
  var availIn = csize_t(input.len)
  var nextIn: ptr uint8
  if input.len != 0: nextIn = cast[ptr uint8](unsafeAddr input[0])
  decodeLoop(d, input, capRemaining):
    var availOut = csize_t(d.scratch.len)
    var nextOut = cast[ptr uint8](addr d.scratch[0])
    let r = brotliStream(d.brs, availIn, nextIn, availOut, nextOut, nil)
    emitScratch(d, result, d.scratch.len - int(availOut), capRemaining)
    if r == brSuccess: d.state = dsDone; break
    if r == brNeedOutput: continue             # output full, keep draining
    if r < brSuccess: raise newException(ValueError, "navi: malformed brotli body")
    break                                       # needs more input: wait for the next chunk

proc updateZstd(d: StreamDecoder, input: openArray[byte], capRemaining: int): string =
  var inb: ZstdBuffer
  var pendingFlush = false   ## the last call filled the scratch exactly, so libzstd
                             ## may still be holding decoded bytes of that frame
  if input.len != 0:
    inb = ZstdBuffer(buf: cast[typeof(ZstdBuffer().buf)](unsafeAddr input[0]),
                     size: csize_t(input.len), pos: 0)
  decodeLoop(d, input, capRemaining):
    # Input drained, and the previous call had output room to spare, so libzstd has
    # flushed everything it decoded (the last step set the state). A call that filled
    # the scratch exactly may still be holding part of a frame, so drain it first
    # rather than dropping those bytes and calling the body truncated (#405).
    if inb.pos >= inb.size and not pendingFlush: break
    d.state = dsMidMember                      # inside a frame until this step completes it
    let wasAt = inb.pos                        # to prove the call made progress
    var outb = ZstdBuffer(buf: cast[typeof(ZstdBuffer().buf)](addr d.scratch[0]),
                          size: csize_t(d.scratch.len), pos: 0)
    let r = zstdStream(d.zds, outb, inb)
    if zstdIsError(r) != 0:
      raise newException(ValueError, "navi: malformed zstd body")
    emitScratch(d, result, int(outb.pos), capRemaining)
    # Only a call that returned with output room left proves the flush is done; r == 0
    # is a fully flushed frame, so it never leaves anything pending.
    pendingFlush = r != 0 and int(outb.pos) == d.scratch.len
    if r == 0:
      # A zstd body may be several concatenated frames (RFC 8878 4), exactly like a
      # multi-member gzip body. A completed frame is a clean boundary, not the end of
      # the body: libzstd starts the next frame on the same DStream, so keep decoding
      # while input remains instead of latching `done` and dropping every later frame.
      #
      # `continue` is the one branch here that loops without an exit condition of its
      # own, so it must never run on a call that did nothing. A frame end that consumed
      # no input and produced no output cannot happen with a working libzstd (starting
      # the next frame reads its magic at least), but a peer must not be able to spin
      # the decode loop forever if one ever did. Stop instead, leaving the state at
      # dsMidMember so the body is reported as truncated rather than silently short.
      if inb.pos == wasAt and outb.pos == 0: break
      d.state = dsAtBoundary
      continue                                  # the loop top breaks once input drains
    if outb.pos == 0: break                     # no progress: needs more input

proc update*(d: StreamDecoder, input: openArray[byte], capRemaining = -1): string =
  ## Decode a chunk of compressed input into as much plaintext as it yields now.
  ## `capRemaining` (-1 = unlimited) bounds how many additional decoded bytes this
  ## call may produce; exceeding it raises ResponseTooLargeError before the whole
  ## chunk is materialized, so one highly-compressible chunk cannot blow the cap.
  case d.kind
  of dkZlib: updateZlib(d, input, capRemaining)
  of dkBrotli: updateBrotli(d, input, capRemaining)
  of dkZstd: updateZstd(d, input, capRemaining)

proc newStreamDecoder*(encoding: string): StreamDecoder =
  ## A decoder for `encoding`, or nil for identity/unknown (pass bytes through).
  case encoding.strip.toLowerAscii
  of "gzip", "x-gzip":
    newZlibDecoder(wbAuto)             # wbAuto detects gzip or zlib-wrapped deflate
  of "deflate":
    # Officially zlib-wrapped, but some servers send raw (headerless) deflate, which
    # wbAuto cannot detect. Allow a one-shot raw fallback on the first chunk so a
    # streamed raw-deflate body decodes like the buffered path (decodeBody) does.
    newZlibDecoder(wbAuto, allowRawRetry = true)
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

type CappedDecoder* = object
  ## The decode-and-size-cap dance the engine repeats at every streamed-body read:
  ## pick the decoder once the content-encoding is known, decode each raw chunk,
  ## and abort when the decoded total passes the cap. Collapsing it into one type
  ## keeps the several body-read sites from drifting.
  dec: StreamDecoder
  ready: bool            ## the decoder has been chosen (once the headers are in)
  seen: int             ## decoded bytes so far, for the cap
  cap: int              ## max decoded bytes; 0 disables
  decompress: bool      ## whether to build a decoder at all

proc initCappedDecoder*(decompress: bool, cap: int): CappedDecoder =
  CappedDecoder(decompress: decompress, cap: cap)

proc encodingResolved*(cd: CappedDecoder): bool = cd.ready
  ## Whether the decoder has already been chosen (on the first non-empty chunk).
  ## Once true the content-encoding has been read, so callers can skip the per-chunk
  ## header lookup they would otherwise pass to `feed` for the whole download.

proc feed*(cd: var CappedDecoder, raw: sink string, encoding: string): string =
  ## Decode one raw body chunk. On the first non-empty chunk the decoder is built
  ## from `encoding` (read only then). Returns the decoded bytes, or "" when the
  ## input was empty or the decoder buffered it without output yet. Raises
  ## ResponseTooLargeError once the decoded total passes the cap. `raw` is a sink so
  ## the identity (no-decoder) path moves it straight out with no copy.
  if raw.len == 0: return ""
  if not cd.ready:
    cd.dec = if cd.decompress: newStreamDecoder(encoding) else: nil
    cd.ready = true
  let decoded =
    if cd.dec != nil:
      # Pass the remaining budget so the decoder aborts mid-inflate rather than
      # materializing an unbounded chunk before the post-check below.
      cd.dec.update(raw.toOpenArrayByte(0, raw.high),
                    if cd.cap > 0: cd.cap - cd.seen else: -1)
    else: raw
  if decoded.len == 0: return ""
  cd.seen += decoded.len
  if cd.cap > 0 and cd.seen > cd.cap:            # identity (no decoder) is capped here
    raise newException(ResponseTooLargeError,
      "navi: response exceeded maxResponseBytes")
  decoded

const truncatedBodyErr* =
  "navi: compressed response body truncated (stream ended mid-decode)"

proc streamComplete*(cd: CappedDecoder): bool =
  ## Whether the body ended at a clean decode boundary. False means a compressed
  ## stream was cut short mid-member, so the caller should raise `truncatedBodyErr`
  ## rather than deliver a partial body as complete. An identity body, or one whose
  ## decoder was never fed, is complete.
  cd.dec == nil or cd.dec.state != dsMidMember

proc markStreamDecoded*(resp: var Response) =
  ## Mark a response whose body was ALREADY decoded downstream (the async h2 mux
  ## decodes per-sid via its `CappedDecoder` before buffering) as decoded, so a later
  ## `decodeBody` does not try to inflate an already-plaintext body. When the
  ## Content-Encoding is a single token we can decode, drop it and set Content-Length
  ## to the body length -- exactly the header rewrite `decodeBody` performs after it
  ## decodes -- so the two paths leave identical headers. A stacked or unknown
  ## encoding is left untouched (the mux did not decode it either).
  if resp.body.len == 0: return        # see `decodeBody`
  let ce = resp.headers.get("content-encoding")
  if ce.len == 0: return
  let e = ce.strip.toLowerAscii
  if e in ["gzip", "x-gzip", "deflate", "br", "zstd"]:
    resp.headers.del("content-encoding")
    resp.headers["content-length"] = $resp.body.len

proc decodeOneLayer(encoding, src: string, limit: int): string =
  ## Decode a fully-buffered body by running it through the same `StreamDecoder` the
  ## streaming path uses, as a single chunk.
  ##
  ## There is deliberately no second, buffered implementation of each codec. Keeping
  ## one meant every rule had to be written twice -- multi-member gzip and multi-frame
  ## zstd, the raw-deflate fallback, what counts as malformed, when the size cap
  ## fires -- and the two copies drifted: the buffered decoder handled concatenated
  ## zstd frames while the streaming one silently dropped everything after the first,
  ## so the same bytes gave different answers depending on how they were fetched.
  ## Now a buffered fetch is just a streamed one with a single chunk.
  ##
  ## `limit` (maxResponseBytes, 0 = off) is enforced inside the decoder, so a
  ## compression bomb is aborted mid-inflate rather than after the whole body is
  ## materialized. A body that ends mid-member is reported as the truncation it is,
  ## exactly as the streaming path does, instead of being handed back part-decoded.
  if src.len == 0: return ""
  let d = newStreamDecoder(encoding)
  if d == nil: return src              # not reachable: decodeBody vets the encodings
  # Not `result`, which Nim never frees when the proc then raises.
  let decoded = d.update(src.toOpenArrayByte(0, src.high),
                         if limit > 0: limit else: -1)
  if d.state == dsMidMember:
    raise newException(IOError, truncatedBodyErr)
  decoded

proc decodeBody*(resp: var Response, opts: NaviConfigBase) =
  ## Decompress the body in place per Content-Encoding, then drop the headers that
  ## described the encoded form. Handles a stacked encoding (e.g. `gzip, br`) by
  ## decoding in reverse of the applied order (RFC 9110 8.4). No-op when
  ## decompression is disabled, the encoding is identity, or any layer is one we
  ## cannot decode (the body is then left untouched, header intact). The same goes for a
  ## response without content: a HEAD or a 304 describes the content that a GET would get.
  if not opts.wantsDecompress or resp.body.len == 0: return
  let ce = resp.headers.get("content-encoding")
  if ce.len == 0: return
  var encodings: seq[string]
  for part in ce.split(','):
    let e = part.strip.toLowerAscii
    if e.len == 0 or e == "identity": continue
    if e notin ["gzip", "x-gzip", "deflate", "br", "zstd"]:
      return   # an encoding we cannot decode: hand back the body as received
    encodings.add e
  if encodings.len == 0: return
  # The header lists encodings in the order they were applied, so undo them from the
  # last one back to the first. Each layer goes through `decodeOneLayer`, i.e. the
  # streaming decoder fed one chunk: the raw-deflate fallback that "deflate" needs
  # (some servers send it headerless) is `newStreamDecoder`'s one-shot retry, so it
  # no longer needs a decode-twice `try`/`except` here either.
  let limit = opts.maxResponseBytes
  for i in countdown(encodings.high, 0):
    resp.body = decodeOneLayer(encodings[i], resp.body, limit)
  resp.headers.del("content-encoding")
  resp.headers["content-length"] = $resp.body.len
