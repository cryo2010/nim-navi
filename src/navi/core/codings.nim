## Which content codings are undone, and what the headers of a response say afterwards. The
## work itself is in `decompress`, or the runtime's on js.

import std/[algorithm, strutils]
import ./headers, ./request, ./response

const maxCodings = 5
  ## Most codings to undo for one body, as in curl. More are an attack: each multiplies the
  ## work that a few bytes can cause.

proc codingsToUndo*(encoding: string): seq[string] =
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

proc markDecoded*(resp: var Response) =
  ## `resp.body` has been decoded: drop the headers that described the encoded form.
  resp.headers.del("content-encoding")
  resp.headers["content-length"] = $resp.body.len

proc markStreamed*(headers: var Headers, status: int, verb: HttpVerb) =
  ## The same for a response whose body is decoded while it is handed out, so that its size
  ## is not known. What is left of a Content-Encoding then says that the body still has it.
  ## Not for a response without content: a HEAD or a 304 describes the content that a GET
  ## would get.
  if verb == HEAD or status in [204, 304] or headers.get("content-length").strip == "0":
    return
  try:
    if codingsToUndo(headers.contentEncoding).len == 0: return
  except ValueError: return            # which the first read of the body raises
  headers.del("content-encoding")
  headers.del("content-length")
