## Fuzz target: the HPACK Huffman coding. As a coded string from a peer the input must decode
## or be refused, and what decodes has one coding only; as a plain string it must survive
## the round trip.
import navi/proto/h2/huffman
include ./fuzzlib

fuzzMain:
  let coded = huffmanEncode(input)
  doAssert coded.len == huffmanLength(input), "wrong length"
  doAssert huffmanDecode(coded) == input, "round trip"
  var plain: string
  var ok = true
  try: plain = huffmanDecode(input)
  except ValueError: ok = false
  if ok: doAssert huffmanEncode(plain) == input, "two codings of one string"
