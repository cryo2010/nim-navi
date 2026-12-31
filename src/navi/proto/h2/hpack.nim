## HPACK header compression (RFC 7541), sans-io.
##
## The encoder is stateless: it indexes the static table where it can and
## otherwise emits literals without indexing. Literal string values are
## Huffman-coded when that is shorter on the wire (via `huffman.nim`). The
## decoder is stateful, maintaining the dynamic table, and handles every
## representation a server may send.

import std/strutils
import ./huffman

type
  HeaderPair* = (string, string)

  DynamicTable = object
    entries: seq[HeaderPair]  ## most-recent first
    size: int                 ## current size in HPACK octets
    maxSize: int              ## current cap (a size update may lower it)
    hardMax: int              ## our advertised SETTINGS_HEADER_TABLE_SIZE; a peer
                              ## size update above this is a COMPRESSION_ERROR

  HpackDecoder* = object
    dyn: DynamicTable
    maxList: int              ## SETTINGS_MAX_HEADER_LIST_SIZE: cap on the decoded
                              ## header list, bounding HPACK amplification

  HpackEncoder* = object

const staticTable: array[1 .. 61, HeaderPair] = [
  (":authority", ""), (":method", "GET"), (":method", "POST"),
  (":path", "/"), (":path", "/index.html"), (":scheme", "http"),
  (":scheme", "https"), (":status", "200"), (":status", "204"),
  (":status", "206"), (":status", "304"), (":status", "400"),
  (":status", "404"), (":status", "500"), ("accept-charset", ""),
  ("accept-encoding", "gzip, deflate"), ("accept-language", ""),
  ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
  ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
  ("content-disposition", ""), ("content-encoding", ""),
  ("content-language", ""), ("content-length", ""), ("content-location", ""),
  ("content-range", ""), ("content-type", ""), ("cookie", ""), ("date", ""),
  ("etag", ""), ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
  ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""),
  ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
  ("link", ""), ("location", ""), ("max-forwards", ""),
  ("proxy-authenticate", ""), ("proxy-authorization", ""), ("range", ""),
  ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""),
  ("set-cookie", ""), ("strict-transport-security", ""),
  ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
  ("www-authenticate", "")]

const entryOverhead = 32  # RFC 7541 section 4.1

const defaultTableSize* = 4096
  ## SETTINGS_HEADER_TABLE_SIZE until the decoder's side sets another (RFC 9113 6.5.2).

const defaultMaxHeaderList* = 256 * 1024
  ## Default SETTINGS_MAX_HEADER_LIST_SIZE (matches common browsers). The decoded
  ## header list -- sum of name + value + 32 per field -- is capped here so a
  ## small header block of indexed references cannot amplify into a huge
  ## allocation (HPACK bomb).

const maxCopied = 4 * 1024 * 1024
  ## What the literals of one header block may decode to. Two octets can put a copy of a
  ## name of 4 KB in the dynamic table, and that work has to be done even for a list that is
  ## over the limit. No block that the connection takes gets here in any other way.

proc initHpackDecoder*(maxSize = defaultTableSize, maxList = defaultMaxHeaderList): HpackDecoder =
  result.dyn.maxSize = maxSize
  result.dyn.hardMax = maxSize
  result.maxList = maxList

# --- Integer and string primitives (RFC 7541 sections 5.1-5.2) ---

proc encodeInteger(value, prefixBits: int): string =
  ## Encode `value` in a `prefixBits`-wide prefix; the caller ORs flag bits into
  ## the first byte.
  let maxPrefix = (1 shl prefixBits) - 1
  if value < maxPrefix:
    result.add char(value)
  else:
    result.add char(maxPrefix)
    var v = value - maxPrefix
    while v >= 128:
      result.add char((v and 0x7f) or 0x80)
      v = v shr 7
    result.add char(v)

proc need(data: string, i: int) {.inline.} =
  ## Guard a read at `i`. A peer can send anything, so truncated or malformed
  ## input must raise a catchable error, never an IndexDefect that crashes the
  ## client (found by fuzzing; see tests/fuzz).
  if i >= data.len:
    raise newException(ValueError, "hpack: truncated header block")

proc decodeInteger(data: string, i: var int, prefixBits: int): int =
  need(data, i)
  let maxPrefix = (1 shl prefixBits) - 1
  result = int(uint8(data[i])) and maxPrefix
  inc i
  if result == maxPrefix:
    var shift = 0
    while true:
      need(data, i)
      if shift >= 28:                 # bound the continuation run (no overflow)
        raise newException(ValueError, "hpack: integer too large")
      let b = int(uint8(data[i])); inc i
      result += (b and 0x7f) shl shift
      shift += 7
      if (b and 0x80) == 0: break

proc encodeString(s: string): string =
  # Huffman-code the value when it is strictly shorter on the wire (RFC 7541 5.2);
  # otherwise emit the raw octets. The decoder reads the H bit either way.
  let hlen = huffmanLength(s)
  if hlen < s.len:
    result = encodeInteger(hlen, 7)
    result[0] = char(uint8(result[0]) or 0x80) # H bit: Huffman-coded
    result.add huffmanEncode(s)
  else:
    result = encodeInteger(s.len, 7)
    result.add s

proc decodeString(data: string, i: var int): string =
  need(data, i)
  let huffman = (uint8(data[i]) and 0x80) != 0
  let length = decodeInteger(data, i, 7)
  if length < 0 or i + length > data.len:
    raise newException(ValueError, "hpack: truncated string")
  # Decode in place. Slicing the literal out first (`data[i ..< i + length]`) cost
  # an allocation plus a byte-at-a-time loop per string -- Nim's string slice --
  # before the value was even looked at, and a Huffman-coded one was then thrown
  # away again (issue #413). A raw literal is copied once with setLen + copyMem,
  # and a coded one is handed to the decoder as a view over the block.
  if length > 0:
    if huffman:
      result = huffmanDecode(data.toOpenArray(i, i + length - 1))
    else:
      result.setLen(length)
      copyMem(addr result[0], unsafeAddr data[i], length)
  i += length

# --- Dynamic table ---

proc evict(dt: var DynamicTable) =
  while dt.size > dt.maxSize and dt.entries.len > 0:
    let last = dt.entries[^1]
    dt.size -= last[0].len + last[1].len + entryOverhead
    dt.entries.setLen(dt.entries.len - 1)

proc add(dt: var DynamicTable, name, value: string) =
  let entrySize = name.len + value.len + entryOverhead
  if entrySize > dt.maxSize:
    dt.entries.setLen(0)
    dt.size = 0
    return
  dt.entries.insert((name, value), 0)
  dt.size += entrySize
  dt.evict()

proc resize(dt: var DynamicTable, newMax: int) =
  # RFC 7541 6.3: a dynamic table size update must not exceed the maximum the
  # decoder advertised (SETTINGS_HEADER_TABLE_SIZE); otherwise a peer could grow
  # our table without bound. Reject it as a decoding (COMPRESSION) error.
  if newMax > dt.hardMax:
    raise newException(ValueError, "hpack: table size update " & $newMax &
      " exceeds the advertised maximum " & $dt.hardMax)
  dt.maxSize = newMax
  dt.evict()

proc lookup(dec: HpackDecoder, index: int): HeaderPair =
  if index >= 1 and index <= 61:
    staticTable[index]
  elif index >= 62 and index - 62 < dec.dyn.entries.len:
    dec.dyn.entries[index - 62]
  else:
    raise newException(ValueError, "hpack: invalid table index " & $index)

# --- Decoder (RFC 7541 section 6) ---

proc decodeLiteral(dec: var HpackDecoder, data: string, i: var int,
                   prefixBits: int): HeaderPair =
  let nameIndex = decodeInteger(data, i, prefixBits)
  let name = if nameIndex == 0: decodeString(data, i) else: dec.lookup(nameIndex)[0]
  result = (name, decodeString(data, i))

proc size(pair: HeaderPair): int = pair[0].len + pair[1].len + entryOverhead

proc sizeAt(dec: HpackDecoder, index: int): int =
  ## What an indexed field adds to the list.
  if index in 1 .. 61: staticTable[index].size
  elif index >= 62 and index - 62 < dec.dyn.entries.len: dec.dyn.entries[index - 62].size
  else: raise newException(ValueError, "hpack: invalid table index " & $index)

proc decode*(dec: var HpackDecoder, headerBlock: string, fields: var seq[HeaderPair],
             keep = true): bool =
  ## Decode a whole header block into `fields`. False if the list is over the limit, and
  ## then there are none: the block is still decoded to its end, since the ones that follow
  ## on the connection need the dynamic table that it leaves. Without `keep` that is all
  ## that happens. Raises `ValueError` for a block that is malformed.
  var i = 0
  var listSize = 0
  var copied = 0
  result = keep
  var seenField = false
  while i < headerBlock.len:
    let b = uint8(headerBlock[i])
    var pair: HeaderPair
    if (b and 0x80) != 0:                      # indexed header field
      let index = decodeInteger(headerBlock, i, 7)
      # Looked at before it is copied, so an indexed-reference bomb costs next to nothing.
      let size = dec.sizeAt(index)
      if result:                       # (or it could overflow where an int has 32 bits)
        listSize += size
        if listSize <= dec.maxList: pair = dec.lookup(index)
    elif (b and 0x40) != 0:                    # literal, incremental indexing
      pair = dec.decodeLiteral(headerBlock, i, 6)
      dec.dyn.add(pair[0], pair[1])
    elif (b and 0x20) != 0:                    # dynamic table size update
      # RFC 7541 4.2: a size update MUST occur at the beginning of a header block,
      # before any header field. A mid-block update is a decoding error (reference
      # decoders treat it as COMPRESSION_ERROR).
      if seenField:
        raise newException(ValueError,
          "hpack: dynamic table size update after a header field")
      dec.dyn.resize(decodeInteger(headerBlock, i, 5))
      continue
    else:                                       # literal, without/never indexed
      pair = dec.decodeLiteral(headerBlock, i, 4)
    seenField = true
    if (b and 0x80) == 0:
      listSize += pair.size
      copied += pair[0].len + pair[1].len
      if copied > maxCopied:
        raise newException(ValueError, "hpack: the header block decodes to more than " &
          $maxCopied & " octets")
    if not result: continue
    if listSize > dec.maxList:
      result = false
      fields.reset()
    else: fields.add pair

proc decode*(dec: var HpackDecoder, headerBlock: string): seq[HeaderPair] =
  ## The fields of a header block. A list over the limit is a `ValueError` too.
  if not dec.decode(headerBlock, result):
    raise newException(ValueError, "hpack: decoded header list exceeds " &
      $dec.maxList & " octets")

# --- Encoder (RFC 7541 section 6, static-indexed + literals) ---

proc staticFind(name, value: string): (int, bool) =
  ## Returns (index, exactMatch). index 0 means no name match.
  var nameOnly = 0
  for idx in 1 .. 61:
    if staticTable[idx][0] == name:
      if staticTable[idx][1] == value: return (idx, true)
      if nameOnly == 0: nameOnly = idx
  (nameOnly, false)

proc tableSizeUpdate*(size: int): string =
  ## A dynamic table size update, which only the start of a header block may hold
  ## (RFC 7541 6.3).
  result = encodeInteger(size, 5)
  result[0] = char(uint8(result[0]) or 0x20)

proc encode*(enc: HpackEncoder, headers: openArray[HeaderPair]): string =
  for (name, value) in headers:
    let lower = name.toLowerAscii
    let (idx, exact) = staticFind(lower, value)
    if exact:
      var b = encodeInteger(idx, 7)
      b[0] = char(uint8(b[0]) or 0x80)         # indexed header field
      result.add b
    else:
      # Literal, name indexed if known. Sensitive fields use the never-indexed
      # representation (0x10 prefix) so a re-encoding intermediary is told not to add
      # them to its dynamic table (RFC 7541 6.2.3/7.1.3); others use literal-without-
      # indexing (0x00 prefix).
      let sensitive = lower in ["authorization", "cookie", "set-cookie",
                                "proxy-authorization"]
      var b = encodeInteger(idx, 4)             # top 4 bits already 0
      if sensitive: b[0] = char(uint8(b[0]) or 0x10)   # never-indexed literal
      result.add b
      if idx == 0: result.add encodeString(lower)
      result.add encodeString(value)
