## Fuzz target: the HTTP/2 frame decoder (untrusted frames from a peer). The frames must not
## depend on how the bytes are cut, and encoding them again must give the input back.
import navi/proto/h2/frame
include ./fuzzlib

proc decodeAll(wire: string, split: bool, seed: int): (seq[Frame], bool) =
  var d: FrameDecoder
  var frame: Frame
  if split:
    for piece in wire.slices(seed):
      d.feed(piece)
      while d.next(frame): result[0].add frame
  else:
    d.feed(wire)
    while d.next(frame): result[0].add frame
  result[1] = d.frameSizeError

fuzzMain:
  let whole = decodeAll(input, false, 0)
  doAssert whole == decodeAll(input, true, splitSeed(input)), "the split changes the frames"
  var again = ""
  for f in whole[0]:
    doAssert f.payload.len <= defaultMaxFrameSize
    again.add encodeFrame(f.typ, f.flags, f.streamId, f.payload)
  doAssert again.len <= input.len
  var i = 0
  for f in whole[0]:                     # (the decoder drops the reserved bit of the stream id)
    for k in 0 ..< 9 + f.payload.len:
      let want = if k == 5: char(uint8(input[i + k]) and 0x7f) else: input[i + k]
      doAssert again[i + k] == want, "a frame does not encode back"
    i += 9 + f.payload.len
