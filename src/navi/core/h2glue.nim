## Conversions between navi's Request/Response and the sans-io h2 connection.

import std/strutils
import ./headers, ./url, ./request, ./response
import ../proto/h2/[conn, hpack]

proc appendMappedHeaders(result: var seq[HeaderPair], headers: Headers) =
  ## Append user headers lowercased, dropping everything that must not cross to h2 or h3
  ## (RFC 9113 8.2.2, RFC 9114 4.2): the connection-specific fields, any field a
  ## `Connection` header nominates, a user pseudo-header (name starting ':', which would land after the
  ## regular fields and be malformed), and a `TE` that is not exactly "trailers".
  ## A blank at either end of a value goes too: http/1.1 has the receiver ignore it, here it
  ## makes the message malformed (RFC 9113 8.2.1).
  ##
  ## A caller's `content-length` is dropped too: `appendRequestFields` adds the right one.
  var nominated: seq[string]
  for (name, value) in headers.pairs:
    if name.toLowerAscii == "connection":
      for tok in value.split(','):
        let t = tok.strip(chars = blanks).toLowerAscii
        if t.len > 0: nominated.add t
  for (name, value) in headers.pairs:
    let lower = name.toLowerAscii
    if lower.len == 0 or lower[0] == ':': continue
    # proxy-authorization: neither is spoken to a proxy, only to the origin (#483).
    if lower in connectionFields or
       lower in ["host", "proxy-authorization", "content-length"]: continue
    if lower in nominated: continue
    let value = value.strip(chars = blanks)
    if lower == "te" and value.toLowerAscii != "trailers": continue
    result.add((lower, value))

proc appendRequestFields(result: var seq[HeaderPair], req: Request) =
  result.appendMappedHeaders(req.headers)
  if req.contentLength >= 0: result.add(("content-length", $req.contentLength))

proc h2HeaderList*(req: Request): seq[HeaderPair] =
  ## Pseudo-headers first, then regular headers (lowercased, connection-specific and
  ## connection-nominated fields dropped, Host replaced by :authority).
  result.add((":method", $req.verb))
  result.add((":scheme", if req.url.isTls: "https" else: "http"))
  result.add((":path", req.url.requestTarget))
  result.add((":authority", req.url.authority))
  result.appendRequestFields(req)

proc h3HeaderList*(req: Request): seq[HeaderPair] =
  ## The regular headers for h3, whose client adds the pseudo-headers itself.
  result.appendRequestFields(req)

proc h2ConnectHeaderList*(url: Url, protocol: string, extra: Headers): seq[HeaderPair] =
  ## Pseudo-headers for an Extended CONNECT (RFC 8441): `:method` is CONNECT with a
  ## `:protocol` (e.g. "websocket"). Unlike a plain CONNECT, `:scheme` and `:path`
  ## are kept (RFC 8441 4) so the request addresses a resource. This is the
  ## WebSocket-over-h2 handshake; `extra` carries sec-websocket-version and any
  ## subprotocol/extension fields (Sec-WebSocket-Key/Accept are NOT used over h2).
  result.add((":method", "CONNECT"))
  result.add((":protocol", protocol))
  result.add((":scheme", if url.isTls: "https" else: "http"))
  result.add((":path", url.requestTarget))
  result.add((":authority", url.authority))
  result.appendMappedHeaders(extra)

proc h2TrailerList*(trailers: Headers): seq[HeaderPair] =
  ## Request trailer fields as HPACK pairs (lowercased names). Pseudo-headers and
  ## fields that are meaningless or forbidden in a trailer section (framing,
  ## routing, and `Trailer` itself, RFC 9110 6.5.1) are dropped -- through the shared
  ## `isForbiddenTrailer`, which h1 filters with too (#296). For h3 as well.
  for (name, value) in trailers.pairs:
    if isForbiddenTrailer(name): continue
    result.add((name.toLowerAscii, value.strip(chars = blanks)))

proc h2TrailerList*(req: Request): seq[HeaderPair] = h2TrailerList(req.trailers)

proc toResponse*(r: sink H2Response): Response =
  var r = r
  var headers: Headers
  for (name, value) in r.headers:
    headers.add(name, value)
  result = initResponse(r.status, "", "HTTP/2", headers, move r.body)
  for (name, value) in r.trailers:
    result.trailers.add(name, value)

