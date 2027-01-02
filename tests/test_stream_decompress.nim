## Streaming-response decompression: the incremental decoder fed across chunk
## boundaries (deterministic), and the end-to-end `stream` path decoding a body.

import unittest
import std/[net, strutils, dynlib]
import navi
import navi/core/[decompress, headers, request, response]
import ./support

proc decode(cd: var CappedDecoder, raw, encoding: string): string =
  ## All that `raw` yields, whatever the number of steps.
  cd.feed(raw, encoding)
  while cd.pending: result.add cd.step()

proc feedSliced(encoding, compressed: string, sliceLen: int): string =
  ## Drive a CappedDecoder with `compressed` split into `sliceLen`-byte pieces,
  ## as if each arrived in its own TCP read. Concatenates the decoded output.
  var cd = initCappedDecoder(decompress = true, cap = 0)
  var i = 0
  while i < compressed.len:
    let n = min(sliceLen, compressed.len - i)
    result.add cd.decode(compressed[i ..< i + n], encoding)
    i += n

suite "incremental decoder across chunk boundaries":
  # Blobs are the same fixtures the buffered tests use: encodings of {"ok":true}.
  let cases = {
    "gzip": "1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000",
    "br": "0f05807b226f6b223a747275657d03",
    "zstd": "28b52ffd04585900007b226f6b223a747275657d6abe13c7",
  }
  for (encoding, hex) in cases:
    test "the incremental decoder should decode " & encoding & " when fed one byte at a time":
      check feedSliced(encoding, hexToBytes(hex), 1) == """{"ok":true}"""
    test "the incremental decoder should decode " & encoding & " when fed in 3-byte slices":
      check feedSliced(encoding, hexToBytes(hex), 3) == """{"ok":true}"""

  test "the incremental decoder should decode a multi-member gzip body (#244)":
    # RFC 1952 permits several concatenated gzip members; each must be decoded, not
    # just the first. Fed one byte at a time so a member boundary lands with no
    # input buffered (the streaming edge case that used to latch `done` early).
    let member = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    check feedSliced("gzip", member & member, 1) == """{"ok":true}{"ok":true}"""
    check feedSliced("gzip", member & member & member, 7) ==
      """{"ok":true}{"ok":true}{"ok":true}"""

  test "the incremental decoder should decode a multi-frame zstd body (#244)":
    # RFC 8878 4: a zstd body may be several concatenated frames, and libzstd starts
    # the next one on the same DStream. The streaming decoder used to latch `done` at
    # the first frame end and silently drop the rest (the buffered path did not).
    let frame = hexToBytes("28b52ffd04585900007b226f6b223a747275657d6abe13c7")
    check feedSliced("zstd", frame & frame, frame.len * 2) ==
      """{"ok":true}{"ok":true}"""                  # both frames in one feed
    check feedSliced("zstd", frame & frame, 1) == """{"ok":true}{"ok":true}"""
    check feedSliced("zstd", frame & frame & frame, 7) ==
      """{"ok":true}{"ok":true}{"ok":true}"""

  test "a body that never decodes to anything should be given up on":
    # Empty stored blocks: no cap on the plaintext would ever stop them.
    let blocks = "\0\0\0\xFF\xFF".repeat(13_000)
    var cd = initCappedDecoder(decompress = true, cap = 1000)
    var taken = 0
    expect ValueError:
      while taken < 32 * 1024 * 1024:
        check cd.decode(blocks, "deflate") == ""
        taken += blocks.len
    check taken in 15 * 1024 * 1024 .. 17 * 1024 * 1024

  test "a deflate body should decode wherever it is split, raw or not (#555)":
    for hex in ["ab56cacf56b22a292a4dad0500", "789cab56cacf56b22a292a4dad050016e30411"]:
      let body = hexToBytes(hex)
      for size in 1 .. body.len:
        check feedSliced("deflate", body, size) == """{"ok":true}"""

  test "a deflate body may be gzip, or raw with an odd first byte (#555)":
    let gzip = "1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000"
    check feedSliced("deflate", hexToBytes(gzip), 1) == """{"ok":true}"""
    # Stored blocks whose padding has bits set, so that the first byte has the 8 of a zlib
    # header: once with a wrong check sum, once with a window that zlib does not have.
    let last = "\x01\x00\x00\xff\xff"
    for (first, plain) in {"\x78": """{"ok":true}""", "\x88": repeat('x', 28)}:
      let n = plain.len
      let block1 = first & chr(n) & "\x00" & chr(255 - n) & "\xff" & plain
      check feedSliced("deflate", block1 & last, 1) == plain

  test "a deflate body of a single byte should count as cut short (#555)":
    var cd = initCappedDecoder(decompress = true, cap = 0)
    check cd.decode("\x4b", "deflate") == ""
    check not cd.streamComplete

  test "the incremental decoder should reject trailing garbage after the last member":
    # Trailing bytes that cannot start another member are a malformed body, not a
    # silently ignored tail (at least as strict as curl).
    let member = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    expect ValueError:
      discard feedSliced("gzip", member & "not-a-gzip-member", 64)
    let frame = hexToBytes("28b52ffd04585900007b226f6b223a747275657d6abe13c7")
    expect ValueError:
      discard feedSliced("zstd", frame & "not-a-zstd-frame", 64)

suite "CappedDecoder (the shared decode-and-cap helper)":
  let gz = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")

  test "it decodes a gzip body fed in slices":
    var cd = initCappedDecoder(decompress = true, cap = 0)
    var got = ""
    var i = 0
    while i < gz.len:
      let n = min(4, gz.len - i)
      got.add cd.decode(gz[i ..< i + n], "gzip")
      i += n
    check got == """{"ok":true}"""

  test "with decompress = false it passes bytes through unchanged":
    var cd = initCappedDecoder(decompress = false, cap = 0)
    check cd.decode("raw bytes", "gzip") == "raw bytes"   # encoding ignored
    check cd.decode("", "gzip") == ""                      # empty stays empty

  test "a body is cut short if any of its codings is (#554)":
    let twice = hexToBytes("1f8b08000000000002ff93efe6600001a6ffabc34e9d0fdba4a5a9e5bb9" &
                           "6956142fc95e5dc406100aa34a89a1f000000")
    for cut in [0, 4]:                        # 4: the outer one only, after all of the text
      var cd = initCappedDecoder(decompress = true, cap = 0)
      check cd.decode(twice[0 ..< ^cut], "gzip, gzip") == """{"ok":true}"""
      check cd.streamComplete == (cut == 0)

  test "it raises ResponseTooLargeError once the decoded total passes the cap":
    var cd = initCappedDecoder(decompress = false, cap = 5)
    check cd.decode("abc", "") == "abc"                    # 3 <= 5
    expect ResponseTooLargeError:
      discard cd.decode("def", "")                         # 3 + 3 = 6 > 5

suite "stream() decompresses the response body":
  test "stream should deliver a gzip body to the sink decoded":
    var port = 0
    let gz = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" &
                  "Content-Length: " & $gz.len & "\r\nConnection: close\r\n\r\n" & gz
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    var collected = ""
    let res = api.stream.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200                    # headers available before draining
    res.each(chunk): collected.add chunk
    check collected == """{"ok":true}"""       # decoded on the way to the sink
    joinThread(th)

  test "stream should leave the body compressed when decompress is false":
    var port = 0
    let gz = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" &
                  "Content-Length: " & $gz.len & "\r\nConnection: close\r\n\r\n" & gz
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.decompress = false
    let api = newNavi(cfg)
    var collected = ""
    let res = api.stream.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    res.each(chunk): collected.add chunk
    check collected == gz                      # raw compressed bytes
    joinThread(th)

suite "stacked content-encoding":
  test "a buffered get should decode a doubly-encoded body (gzip, gzip)":
    var port = 0
    # {"ok":true} gzipped twice; Content-Encoding lists them in applied order.
    let body = hexToBytes(
      "1f8b08000000000002ff93efe6600001a6ffabc34e9d0fdba4a5a9e5bb9" &
      "6956142fc95e5dc406100aa34a89a1f000000")
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip, gzip\r\n" &
                  "Content-Length: " & $body.len & "\r\nConnection: close\r\n\r\n" & body
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let res = newNavi().get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    check res.body == """{"ok":true}"""         # both gzip layers undone, in reverse
    check not res.headers.contains("content-encoding")
    joinThread(th)

suite "multi-member gzip (RFC 1952)":
  test "a buffered get should decode all concatenated gzip members (#244)":
    var port = 0
    # Two independent gzip members of {"ok":true} concatenated: a valid gzip body
    # that curl/Go decode whole. The buffered path used to stop after the first.
    let member = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    let body = member & member
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" &
                  "Content-Length: " & $body.len & "\r\nConnection: close\r\n\r\n" & body
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let res = newNavi().get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    check res.body == """{"ok":true}{"ok":true}"""
    joinThread(th)


suite "multi-frame zstd (RFC 8878)":
  test "a buffered get should decode all concatenated zstd frames (#244)":
    var port = 0
    # Two independent zstd frames of {"ok":true} concatenated: a valid zstd body, the
    # zstd counterpart of a multi-member gzip body.
    let frame = hexToBytes("28b52ffd04585900007b226f6b223a747275657d6abe13c7")
    let body = frame & frame
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n" &
                  "Content-Length: " & $body.len & "\r\nConnection: close\r\n\r\n" & body
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let res = newNavi().get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    check res.body == """{"ok":true}{"ok":true}"""
    joinThread(th)

suite "the buffered path runs on the streaming decoder":
  test "a response without content should keep its headers (#523)":
    # Those of a HEAD or a 304 describe what a GET would get.
    for rewrite in [proc(r: var Response) = decodeBody(r, NaviConfigBase(decompress: true)),
                    markStreamDecoded]:
      var r = Response(status: 304, headers: initHeaders({
        "Content-Encoding": "gzip", "Content-Length": "1234"}))
      rewrite(r)
      check r.headers.get("content-encoding") == "gzip"
      check r.headers.get("content-length") == "1234"

  # `decodeBody` has no codec implementation of its own any more: it feeds the whole
  # body to the same StreamDecoder a streamed response uses. These cover the rules
  # that used to live in the deleted buffered trio, so the two paths cannot drift.
  proc rawGet(body, encoding: string, retries = 0): Response =
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: " & encoding & "\r\n" &
                  "Content-Length: " & $body.len & "\r\nConnection: close\r\n\r\n" & body
    var th: Thread[ServerCtx]
    var port = 0
    startRaw(th, port, payload)
    var cfg = initNaviConfig()
    cfg.retry.limit = retries
    # Join on every path: a get() that raises (the truncated-body and trailing-bytes
    # tests expect one) used to skip the join, so `th` was destroyed, freeing the
    # payload the server thread was still handing to send(); ASan caught that as a
    # heap-use-after-free, once in a while, attributed to whichever test ran next.
    try:
      result = newNavi(cfg).get("http://127.0.0.1:" & $port & "/")
    finally:
      joinThread(th)

  test "a zlib-wrapped deflate body should decode":
    let res = rawGet(hexToBytes("789cab56cacf56b22a292a4dad050016e30411"), "deflate")
    check res.status == 200
    check res.body == """{"ok":true}"""
    check not res.headers.contains("content-encoding")
    check res.headers["content-length"] == $res.body.len

  test "a raw (headerless) deflate body should decode too (#244)":
    # Officially `deflate` is zlib-wrapped, but servers send it bare. The buffered
    # path used to get that from its own decode-twice try/except; it now rides the
    # streaming decoder, which has the only copy of the rule.
    let res = rawGet(hexToBytes("ab56cacf56b22a292a4dad0500"), "deflate")
    check res.status == 200
    check res.body == """{"ok":true}"""

  test "a brotli body should decode":
    let res = rawGet(hexToBytes("0f05807b226f6b223a747275657d03"), "br")
    check res.status == 200
    check res.body == """{"ok":true}"""

  test "a body cut short mid-member should raise, not return a partial body (#244)":
    # Reported as the truncation it is, with the same message the streamed path uses,
    # instead of being handed back part-decoded (what the buffered brotli and zstd
    # decoders did). The full Content-Length arrives, so this is a decode-level
    # truncation, not a transport one.
    let gz = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    expect IOError:
      discard rawGet(gz[0 ..< gz.len - 6], "gzip")

  test "trailing bytes after the last member should raise":
    let gz = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    expect ValueError:
      discard rawGet(gz & "trailing garbage", "gzip")

  test "maxResponseBytes should abort a buffered decode mid-inflate":
    let gz = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    var cfg = initNaviConfig()
    cfg.maxResponseBytes = 3                     # the body decodes to 11 bytes
    cfg.retry.limit = 0
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" &
                  "Content-Length: " & $gz.len & "\r\nConnection: close\r\n\r\n" & gz
    var th: Thread[ServerCtx]
    var port = 0
    startRaw(th, port, payload)
    expect ResponseTooLargeError:
      discard newNavi(cfg).get("http://127.0.0.1:" & $port & "/")
    joinThread(th)


# --- test-only compressors -------------------------------------------------
# navi only decodes, so the boundary fixtures below have to be produced here:
# zlib's deflate (gzip-wrapped, zlib-wrapped and raw) and libzstd's one-shot
# compressor, bound the way decompress.nim binds the matching decoders. libz
# loads by name everywhere; libzstd needs the same Homebrew fallback the
# library's own loader uses, since macOS does not search those dirs.
when defined(windows):
  const zlibDll = "zlib1.dll"
  const zstdDll = "libzstd.dll"
elif defined(macosx):
  const zlibDll = "libz.1.dylib"
  const zstdDll = "libzstd.1.dylib"
else:
  const zlibDll = "libz.so.1"
  const zstdDll = "libzstd.so.1"

type ZStream {.pure.} = object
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

proc deflateInit2(strm: ptr ZStream, level, meth, windowBits, memLevel,
                  strategy: cint, version: cstring, streamSize: cint): cint
  {.cdecl, dynlib: zlibDll, importc: "deflateInit2_".}
proc deflate(strm: ptr ZStream, flush: cint): cint {.cdecl, dynlib: zlibDll, importc.}
proc deflateEnd(strm: ptr ZStream): cint {.cdecl, dynlib: zlibDll, importc.}

type
  ZstdBoundFn = proc(n: csize_t): csize_t {.cdecl, gcsafe, raises: [].}
  ZstdCompressFn = proc(dst: pointer, dstCap: csize_t, src: pointer,
                        srcSize: csize_t, level: cint): csize_t
    {.cdecl, gcsafe, raises: [].}

var zstdBound: ZstdBoundFn
var zstdComp: ZstdCompressFn

proc loadZstdEncoder() =
  if zstdComp != nil: return
  var lib = loadLib(zstdDll)
  when defined(macosx):
    if lib == nil: lib = loadLib("/opt/homebrew/lib/" & zstdDll)
    if lib == nil: lib = loadLib("/usr/local/lib/" & zstdDll)
  when defined(windows):
    if lib == nil: lib = loadLib("zstd.dll")
  doAssert lib != nil, "cannot load " & zstdDll
  zstdBound = cast[ZstdBoundFn](lib.symAddr("ZSTD_compressBound"))
  zstdComp = cast[ZstdCompressFn](lib.symAddr("ZSTD_compress"))
  doAssert zstdBound != nil and zstdComp != nil, zstdDll & " lacks ZSTD_compress"

proc zdeflate(src, wrapper: string, level = 6): string =
  ## Compress `src` with zlib: "gzip", "zlib" (what `deflate` officially means) or
  ## "raw" (headerless deflate, which some servers send as `deflate` anyway).
  let wb =
    case wrapper
    of "gzip": cint(15 + 16)
    of "raw": cint(-15)
    else: cint(15)
  var strm = ZStream()
  doAssert deflateInit2(addr strm, cint(level), 8, wb, 8, 0, "1",
                        cint(sizeof(ZStream))) == 0
  defer: discard deflateEnd(addr strm)
  if src.len > 0:
    strm.nextIn = cast[ptr uint8](unsafeAddr src[0])
    strm.availIn = cuint(src.len)
  var chunk = newString(65536)
  while true:
    strm.nextOut = cast[ptr uint8](addr chunk[0])
    strm.availOut = cuint(chunk.len)
    let ret = deflate(addr strm, cint(4))            # Z_FINISH
    let produced = chunk.len - int(strm.availOut)
    if produced > 0: result.add chunk[0 ..< produced]
    if ret == 1: break                               # Z_STREAM_END
    doAssert ret == 0, "deflate failed"

proc zstdify(src: string, level = 3): string =
  loadZstdEncoder()
  let bound = int(zstdBound(csize_t(src.len)))
  result = newString(bound)
  let n = zstdComp(addr result[0], csize_t(bound),
                   (if src.len > 0: unsafeAddr src[0] else: nil),
                   csize_t(src.len), cint(level))
  result.setLen(int(n))

suite "output that fills the decode scratch buffer exactly (#405)":
  # Each decode iteration hands the codec a 16 KiB scratch buffer. zlib pulls input
  # into its internal bit buffer, so a call can come back having consumed every
  # input byte with the scratch completely full and a match still half written;
  # libzstd can likewise fill the buffer with part of a frame left to flush. Both
  # loops used to stop on "no input left" alone, dropping those pending bytes and
  # with them Z_STREAM_END: the buffered path then reported a valid body as
  # truncated, and the streamed path delivered it short.
  const scratch = 16384              # decodeScratchSize in decompress.nim

  proc boundarySizes(): seq[int] =
    ## Decoded lengths that land on, or just past, a scratch boundary. The pending
    ## tail is at most one deflate match, so the lengths that trip it sit within a
    ## few hundred bytes of the boundary; which ones exactly depends on the zlib
    ## build, so sweep the window instead of pinning one magic length.
    for extra in 0 .. 300:
      result.add scratch + extra
      result.add 2 * scratch + extra

  proc fixtures(plain: string): seq[(string, string, string)] =
    ## (label, content-encoding, compressed body) for every encoding navi decodes
    ## with a scratch loop. A run of one byte is what makes zlib emit long matches,
    ## the shape that leaves output pending when the scratch fills.
    @[("gzip", "gzip", zdeflate(plain, "gzip")),
      ("deflate/zlib", "deflate", zdeflate(plain, "zlib")),
      ("deflate/raw", "deflate", zdeflate(plain, "raw")),
      ("zstd", "zstd", zstdify(plain))]

  test "input without end that decodes to nothing should raise (#564)":
    var cd = initCappedDecoder(true, 0)
    cd.feed("\x1f\x8b\x08\x08\0\0\0\0\0\0", "gzip")   # a file name comes next
    let name = repeat('a', 1 shl 20)
    expect ValueError:
      for _ in 1 .. 20:
        cd.feed(name, "")
        while cd.pending: check cd.step() == ""

  test "a body should come out in steps, however little input it takes (#553)":
    # Sizes around the step as well: what a step leaves in the codec is not lost.
    for n in [decodeStepSize - 1, decodeStepSize, decodeStepSize + 1, 1_000_000]:
      let plain = repeat('x', n)
      for (label, encoding, body) in fixtures(plain):
        checkpoint label & " n=" & $n
        var cd = initCappedDecoder(true, 0)
        cd.feed(body, encoding)
        var got = ""
        while cd.pending:
          let piece = cd.step()
          check piece.len <= decodeStepSize
          got.add piece
        check got == plain and cd.streamComplete

  test "a step should end after a bounded amount of input, too (#553)":
    # 16 MiB that decode to nothing, given in one piece: empty blocks and empty members.
    let member = hexToBytes("1f8b080000000000000303000000000000000000")
    let frame = hexToBytes("28b52ffd2000010000")
    for (encoding, unit) in {"deflate": "\x00\x00\x00\xff\xff", "gzip": member,
                             "zstd": frame}:
      checkpoint encoding
      var cd = initCappedDecoder(true, 0)
      cd.feed(repeat(unit, 1 shl 20 div unit.len), encoding)
      var steps = 0
      while cd.pending:
        check cd.step() == ""
        inc steps
      check steps == 16

  test "the buffered path should decode such a body whole, not call it truncated":
    var failures: seq[string]
    for n in boundarySizes():
      let plain = repeat('x', n)
      for (label, encoding, body) in fixtures(plain):
        var resp = initResponse(200, "", "HTTP/1.1",
                                initHeaders({"content-encoding": encoding}), body)
        try:
          decodeBody(resp, NaviConfigBase(decompress: true))
          if resp.body != plain:
            failures.add label & " n=" & $n & ": got " & $resp.body.len & " bytes"
        except CatchableError as e:
          failures.add label & " n=" & $n & ": " & e.msg
    if failures.len > 0:
      checkpoint "first failures: " & failures[0 .. min(4, failures.high)].join("; ")
    check failures.len == 0

  test "the streaming path should emit every byte and end at a clean boundary":
    var failures: seq[string]
    for n in boundarySizes():
      let plain = repeat('x', n)
      for (label, encoding, body) in fixtures(plain):
        for sliceLen in [body.len, 1024]:        # whole body, then split across reads
          var cd = initCappedDecoder(decompress = true, cap = 0)
          var got = ""
          var i = 0
          try:
            while i < body.len:
              let take = min(sliceLen, body.len - i)
              got.add cd.decode(body[i ..< i + take], encoding)
              i += take
          except CatchableError as e:
            failures.add label & " n=" & $n & " slice=" & $sliceLen & ": " & e.msg
            continue
          if got != plain:
            failures.add label & " n=" & $n & " slice=" & $sliceLen &
              ": got " & $got.len & " bytes"
          elif not cd.streamComplete():
            failures.add label & " n=" & $n & " slice=" & $sliceLen & ": incomplete"
    if failures.len > 0:
      checkpoint "first failures: " & failures[0 .. min(4, failures.high)].join("; ")
    check failures.len == 0

  test "an end-to-end streamed response should deliver the whole decoded body":
    # The same shape over a real socket: a headerless `deflate` body whose decode
    # fills the scratch exactly and leaves zlib holding the tail. This used to stop
    # at 16384 bytes and fail the read with "compressed response body truncated".
    var port = 0
    let plain = repeat('x', scratch + 67)
    let body = zdeflate(plain, "raw")
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n" &
                  "Content-Length: " & $body.len & "\r\nConnection: close\r\n\r\n" & body
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    var collected = ""
    let res = api.stream.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    res.each(chunk): collected.add chunk
    check collected == plain
    joinThread(th)
