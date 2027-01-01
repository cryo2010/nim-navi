## Fuzz target: the HPACK decoder (untrusted header blocks from a peer).
##
## The input is several blocks, each with its length in front, for one decoder, since the
## dynamic table carries over. A second decoder that keeps nothing must stay in step with it,
## and what was decoded must survive navi's own encoder.
import std/[importutils, strutils]
import navi/proto/h2/hpack
include ./fuzzlib

privateAccess(HpackDecoder)
privateAccess(typeof(HpackDecoder().dyn))

const maxList = 2048      # small, so that short inputs reach the limit

fuzzMain:
  var cur = Cursor(data: input)
  var dec = initHpackDecoder(maxList = maxList)
  var shadow = initHpackDecoder(maxList = maxList)
  while not cur.done:
    let headerBlock = cur.nextBytes(cur.nextByte)
    var fields, none: seq[HeaderPair]
    var fits, bad, shadowBad: bool
    try: fits = dec.decode(headerBlock, fields)
    except ValueError: bad = true
    try: discard shadow.decode(headerBlock, none, keep = false)
    except ValueError: shadowBad = true
    doAssert bad == shadowBad, "skipping a block fails differently"
    doAssert dec.dyn == shadow.dyn, "skipping a block leaves another table"
    doAssert none.len == 0
    if bad: break                          # a connection error: nothing follows
    var size = 0
    for (k, v) in dec.dyn.entries: size += k.len + v.len + 32
    doAssert size == dec.dyn.size and size <= dec.dyn.maxSize and
      dec.dyn.maxSize <= defaultTableSize, "the table is over its limit"
    size = 0
    for (k, v) in fields: size += k.len + v.len + 32
    doAssert size <= maxList, "the list is over its limit"
    doAssert fits or fields.len == 0
    var want: seq[HeaderPair]
    for (k, v) in fields: want.add (k.toLowerAscii, v)
    var fresh = initHpackDecoder()
    doAssert fresh.decode(HpackEncoder().encode(fields)) == want, "round trip"
