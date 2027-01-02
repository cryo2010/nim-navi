## Fuzz target: decompression of response bodies.
##
## The first byte picks the codings, the second the limit and whether the rest is a compressed
## body (of a hostile server) or a plain one, which is then compressed here and has to come
## back. A body decoded at once and one decoded from a stream must be the same, never over
## the limit, and no step may yield more than a bounded piece.
import std/strutils
import navi/core/[decompress, headers, request, response]
include ./fuzzlib

const
  codings = ["gzip", "deflate", "br", "zstd", "gzip, br", "zstd, gzip", "br,br,br",
             "x-gzip", "identity", "gzip,gzip,gzip,gzip,gzip", "gzip, br, zstd", "deflate, zstd"]
  maxStep = 64 * 1024

# The compressors of the same libraries.
proc zBound(n: culong): culong {.cdecl, importc: "compressBound", dynlib: "libz.so.1".}
proc zCompress(dst: pointer, dstLen: ptr culong, src: cstring, n: culong, level: cint): cint
  {.cdecl, importc: "compress2", dynlib: "libz.so.1".}
proc zCrc(crc: culong, data: cstring, n: cuint): culong
  {.cdecl, importc: "crc32", dynlib: "libz.so.1".}
proc brBound(n: csize_t): csize_t
  {.cdecl, importc: "BrotliEncoderMaxCompressedSize", dynlib: "libbrotlienc.so.1".}
proc brCompress(quality, window, mode: cint, n: csize_t, src: cstring, dstLen: ptr csize_t,
                dst: pointer): cint
  {.cdecl, importc: "BrotliEncoderCompress", dynlib: "libbrotlienc.so.1".}
proc zstdBound(n: csize_t): csize_t
  {.cdecl, importc: "ZSTD_compressBound", dynlib: "libzstd.so.1".}
proc zstdCompress(dst: pointer, cap: csize_t, src: cstring, n: csize_t, level: cint): csize_t
  {.cdecl, importc: "ZSTD_compress", dynlib: "libzstd.so.1".}

proc deflated(plain: string): string =
  var n = zBound(culong(plain.len))
  result = newString(int(n))
  doAssert zCompress(addr result[0], addr n, plain.cstring, culong(plain.len), 6) == 0
  result.setLen(int(n))

proc compress(plain, coding: string): string =
  case coding
  of "deflate": result = plain.deflated
  of "gzip", "x-gzip":
    result = "\x1F\x8B\x08\0\0\0\0\0\0\x03" & plain.deflated[2 .. ^5]
    for word in [uint32(zCrc(0, plain.cstring, cuint(plain.len))), uint32(plain.len)]:
      for shift in [0, 8, 16, 24]: result.add char((word shr shift) and 0xFF)
  of "br":
    var n = brBound(csize_t(plain.len)) + 16
    result = newString(int(n))
    doAssert brCompress(5, 22, 0, csize_t(plain.len), plain.cstring, addr n, addr result[0]) == 1
    result.setLen(int(n))
  of "zstd":
    let cap = zstdBound(csize_t(plain.len))
    result = newString(int(cap))
    let n = zstdCompress(addr result[0], cap, plain.cstring, csize_t(plain.len), 3)
    doAssert n <= cap
    result.setLen(int(n))
  else: result = plain

type Outcome = tuple[body, error: string]

template guarded(o: var Outcome, body: untyped) =
  try: body
  except ResponseTooLargeError: o.error = "too large"
  except ValueError: o.error = "malformed"
  except IOError: o.error = "truncated"

proc atOnce(wire, encoding: string, cap: int): Outcome =
  var config = NaviConfigBase(decompress: true, maxRedirects: 20)
  config.maxResponseBytes = cap
  var resp = initResponse(200, "", "HTTP/1.1",
                          initHeaders({"Content-Encoding": encoding}), wire)
  result.guarded: resp.decodeBody(config)
  if result.error.len == 0:
    result.body = resp.body
    if wire.len > 0 and encoding != "identity":
      doAssert resp.headers.get("content-length") == $resp.body.len
      doAssert not resp.headers.contains("content-encoding")

proc streamed(wire, encoding: string, cap: int): Outcome =
  result.guarded:
    var cd = initCappedDecoder(true, cap)
    for piece in wire.slices(splitSeed(wire)):
      cd.feed(piece, encoding)
      var idle = 0
      while cd.pending:
        let got = cd.step()
        doAssert got.len <= maxStep, "a step of " & $got.len & " bytes"
        idle = if got.len == 0: idle + 1 else: 0
        doAssert idle < 1000, "no end of steps without output"
        result.body.add got
      doAssert result.body.len <= cap, "over the limit"
    if not cd.streamComplete: raise newException(IOError, "truncated")
  if result.error.len > 0: result.body = ""      # (how much came before does not matter)

proc hasEmptyCompressedBlock(wire: string): bool =
  ## Whether a zstd body has a block that is said to be compressed and is empty. The format does
  ## not allow it. libzstd 1.5.7 refuses it in a frame that it gets as a whole, and takes it for
  ## a block without content in one that comes in pieces.
  var at = 0
  proc number(bytes: int): int =                 # little-endian
    if at + bytes > wire.len: at = wire.len + 1  # the end
    else:
      for i in 0 ..< bytes: result = result or (ord(wire[at + i]) shl (8 * i))
      at += bytes
  while at < wire.len:
    let magic = number(4)
    if (magic and 0xFFFFFFF0) == 0x184D2A50:     # a frame to skip
      let size = number(4)
      at += size
      continue
    if magic != 0xFD2FB528: return false
    let descriptor = number(1)
    let single = (descriptor and 0x20) != 0
    if not single: discard number(1)             # the window
    discard number([0, 1, 2, 4][descriptor and 3])
    at += [(if single: 1 else: 0), 2, 4, 8][descriptor shr 6]
    while at < wire.len:
      let header = number(3)
      if at > wire.len: return false
      let (kind, size) = ((header shr 1) and 3, header shr 3)
      if kind == 2 and size == 0: return true
      at += (if kind == 1: 1 else: size)
      if (header and 1) != 0: break
    if (descriptor and 4) != 0: at += 4          # the checksum

fuzzMain:
  var cur = Cursor(data: input)
  let encoding = codings[cur.nextByte mod codings.len]
  let opts = cur.nextByte
  let data = input.substr(2)
  # Always with a limit: a few bytes may stand for gigabytes.
  let cap = [100, 20_000, 1_000_000, 4_000_000][opts and 3]
  if (opts and 4) != 0:
    let plain = data.repeat(1 + (opts shr 3))
    var wire = plain
    for coding in encoding.split(','): wire = wire.compress(coding.strip)
    for got in [atOnce(wire, encoding, cap), streamed(wire, encoding, cap)]:
      if encoding == "identity" or plain.len <= cap:
        if encoding != "identity" or plain.len <= cap:
          doAssert got.error == "" and got.body == plain, encoding & ": " & got.error
      else: doAssert got.error == "too large", encoding & ": " & got.error
    if encoding in ["gzip", "zstd"] and 2 * plain.len <= cap:
      for got in [atOnce(wire & wire, encoding, cap), streamed(wire & wire, encoding, cap)]:
        doAssert got.error == "" and got.body == plain & plain, encoding & ": the second member"
    if encoding == "deflate" and plain.len <= cap:
      let got = atOnce(wire[2 .. ^5], encoding, cap)     # without the zlib frame
      doAssert got.error == "" and got.body == plain, "raw deflate: " & got.error
    if encoding != "identity" and wire.len > 1:  # (an empty body is complete)
      let cut = wire.substr(0, wire.len - 2)
      for got in [atOnce(cut, encoding, cap), streamed(cut, encoding, cap)]:
        doAssert got.error != "", encoding & ": passes without its last byte"
  else:
    let whole = atOnce(data, encoding, cap)
    let pieces = streamed(data, encoding, cap)
    let quirk = encoding.endsWith("zstd") and whole.error == "malformed" and
      pieces.error == "" and data.hasEmptyCompressedBlock
    if encoding != "identity" and not quirk:     # its limit is for the one who reads
      # Input that is wrong in two ways may fail with either error.
      doAssert (whole.error == "") == (pieces.error == ""), encoding & ": at once '" &
        whole.error & "', in pieces '" & pieces.error & "'"
      doAssert whole.body == pieces.body, encoding & ": the split changes the body"
      doAssert whole.body.len <= cap
