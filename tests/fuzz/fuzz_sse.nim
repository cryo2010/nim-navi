## Fuzz target: the event-stream parser (untrusted text from a server).
##
## The input is a stream. Fed in one piece or in many it must give the same events, and they
## must be those of a second, naive parser that follows the WHATWG steps word by word. After
## that the connection is lost: `reset` must leave nothing behind but the id and the delay.
import std/[options, strutils]
import navi/proto/sse
include ./fuzzlib

type Outcome = object
  events: seq[SseEvent]
  id: string
  retry: int

proc drain(p: var SseParser): seq[SseEvent] =
  while true:
    let ev = p.next
    if ev.isNone: return
    result.add ev.get

proc naive(text: string): Outcome =
  ## WHATWG HTML 9.2.5 and 9.2.6, with the whole stream at hand. A BOM that is all there is
  ## yields no event either way.
  result.retry = -1
  var text = text
  text.removePrefix("\xEF\xBB\xBF")
  var lines = text.replace("\r\n", "\n").replace("\r", "\n").split('\n')
  discard lines.pop()                            # not ended, so not processed
  var data, kind, id = ""
  var any = false
  for line in lines:
    if line.len == 0:
      result.id = id
      if any:
        result.events.add SseEvent(event: (if kind.len == 0: "message" else: kind),
                                   data: data[0 .. ^2], id: id, retry: result.retry)
      data = ""
      kind = ""
      any = false
      continue
    let colon = line.find(':')
    if colon == 0: continue
    let field = if colon < 0: line else: line[0 ..< colon]
    var value = if colon < 0: "" else: line[colon + 1 .. ^1]
    if value.startsWith(' '): value = value[1 .. ^1]
    case field
    of "data": data.add value & "\n"; any = true
    of "event": kind = value
    of "id": (if '\0' notin value: id = value)
    of "retry":
      if value.len > 0 and value.allCharsInSet(Digits):
        let digits = value.strip(trailing = false, chars = {'0'})
        # Anything beyond an `int` stands for the largest one.
        let most = $int.high
        result.retry = if digits.len > most.len or digits.len == most.len and digits > most:
                         int.high
                       elif digits.len == 0: 0
                       else: parseInt(digits)
    else: discard

proc `==`(a, b: SseEvent): bool =
  a.event == b.event and a.data == b.data and a.id == b.id and a.retry == b.retry

fuzzMain:
  var whole = initSseParser()
  whole.feed(input)
  let got = Outcome(events: whole.drain, id: whole.lastEventId, retry: whole.retryMs)

  var pieces = initSseParser()
  var split = Outcome()
  for piece in input.slices(splitSeed(input)):
    pieces.feed(piece)
    split.events.add pieces.drain
  split.id = pieces.lastEventId
  split.retry = pieces.retryMs
  doAssert got == split, "the split changes the events:\n" & $got & "\n" & $split
  # Up to three bytes, the parser may still wait for the rest of a BOM.
  if input.len >= 3:
    let want = naive(input)
    doAssert got == want, "not the events of the standard:\n" & $got & "\n" & $want

  let resume = pieces.resumeId
  doAssert resume == resume.strip(chars = {' ', '\t'}), "blanks around the resume id"
  doAssert not resume.contains({'\0', '\r', '\n'}), "the resume id would split a header"
  pieces.reset()
  doAssert pieces.lastEventId == split.id and pieces.retryMs == split.retry, "reset lost them"
  var bom = pieces
  bom.feed("\xEF\xBB\xBFdata: canary\n\n")
  doAssert bom.drain.len == 1, "the BOM of the next connection"
  var lf = pieces
  lf.feed("\n\n\ndata: canary\n\n")
  doAssert lf.drain.len == 1
  var seeded = initSseParser("seed")
  seeded.feed("data: x\n\n")
  doAssert seeded.drain[0].id == "seed", "the id to resume from is lost"
  pieces.feed("data: canary\n\n")
  let after = pieces.drain
  doAssert after.len == 1 and after[0] == SseEvent(event: "message", data: "canary",
    id: split.id, retry: split.retry), "the last connection shows through: " & $after

  # The delay, whatever the server and the caller ask for.
  for ceiling in [0, 1, 5000, int.high]:
    for base in [0, 1000, int.high]:
      for delay in [sseRetryDelay(got.retry, 100, ceiling),
                    sseBackoff(got.retry, base, 100, ceiling)]:
        doAssert delay >= 0, "negative delay"
        if ceiling in 1 .. 5000:
          doAssert delay in min(100, ceiling) .. ceiling, "delay " & $delay & " of " & $ceiling
  doAssert not isEventStream("text/html")
  doAssert isEventStream(input) ==
    (input.split(';')[0].strip.toLowerAscii == "text/event-stream")
  if got.retry in 1 .. 2000:
    doAssert sseBackoff(got.retry, 0, 0, 5000) >= min(2 * got.retry, 5000), "no backoff"
