## navi/js response-sink runtime checks, run under Node against a small HTTP server
## (see js_sink.sh). nim check -b:js is insufficient (a prior js bug shipped that
## way), so this exercises the sink end to end under Node:
##   1. chunked delivery: a bool sink receives the whole body, res.body is empty.
##   2. bool-stop truncation: returning false stops early; res.bodyTruncated is set
##      and the request still resolves.
##   3. void form: a void sink always continues.
##   4. delivery rule: a 503-then-200 (retry) delivers only the final 200 body.
##   5. throw + non-2xx: a 404 never calls the sink and raises HttpError.
##   6. stream() cancelled while its body producer runs sends nothing.
##   7. the body of a response that is retried is not waited for (#662).
##   8. the headers are those of the body handed out: fetch decodes it, but leaves the
##      Content-Encoding and the Content-Length of the encoded one in them.

import std/strutils
import navi/js

const base = "http://127.0.0.1:9522"

proc bytesToStr(b: seq[byte]): string =
  result = newString(b.len)
  for i in 0 ..< b.len: result[i] = char(b[i])

proc chunkedDelivery(): Future[void] {.async.} =
  let api = newNavi()
  var got = ""
  let sink = proc(data: seq[byte]): Future[bool] {.async.} =
    got.add bytesToStr(data); return true
  let res = await api.get(base & "/body", sink = sink)
  doAssert res.status == 200, "status " & $res.status
  doAssert res.body == "", "body should be empty, got: " & res.body
  doAssert got == "Hello, chunked world!", "delivered: " & got
  doAssert not res.bodyTruncated
  echo "OK: chunked delivery"

proc earlyStop(): Future[void] {.async.} =
  let api = newNavi()
  var chunks = 0
  let sink = proc(data: seq[byte]): Future[bool] {.async.} =
    inc chunks; return false                 # stop after the first chunk
  let res = await api.get(base & "/body", sink = sink)
  doAssert res.status == 200
  doAssert res.bodyTruncated, "expected bodyTruncated"
  doAssert res.body == ""
  doAssert chunks == 1, "chunks: " & $chunks
  echo "OK: early stop truncation, request resolved"

proc voidForm(): Future[void] {.async.} =
  let api = newNavi()
  var got = ""
  let sink = proc(data: seq[byte]): Future[void] {.async.} =
    got.add bytesToStr(data)
  let res = await api.get(base & "/body", sink = sink)
  doAssert res.status == 200
  doAssert got == "Hello, chunked world!", "delivered: " & got
  echo "OK: void form delivers the whole body"

proc retryDeliversFinalOnly(): Future[void] {.async.} =
  let api = newNavi()
  var got = ""
  let sink = proc(data: seq[byte]): Future[bool] {.async.} =
    got.add bytesToStr(data); return true
  let res = await api.get(base & "/retry", sink = sink)
  doAssert res.status == 200, "status " & $res.status
  doAssert got == "recovered", "delivered: " & got   # never the 503 body
  echo "OK: retry delivers the final body only"

proc throwNeverCallsSink(): Future[void] {.async.} =
  let api = newNavi()
  var called = false
  let sink = proc(data: seq[byte]): Future[bool] {.async.} =
    called = true; return true
  var raised = false
  try:
    discard await api.get(base & "/notfound", sink = sink)
  except HttpError as e:
    raised = true
    doAssert e.response.body.len > 0, "HttpError should carry the body"
  doAssert raised, "expected HttpError"
  doAssert not called, "sink must not be called for a thrown non-2xx"
  echo "OK: throw + non-2xx never calls the sink"

proc cancelledProducer(): Future[void] {.async.} =
  let api = newNavi()
  let token = newCancelToken()
  var asked = 0
  let body = proc(): Future[string] {.async.} =
    inc asked
    token.cancel()
    return (if asked == 1: "x" else: "")
  var cancelled = false
  try: discard await api.stream(POST, base & "/body", body = body, cancel = token)
  except RequestCancelledError: cancelled = true
  doAssert cancelled, "the request went out in spite of the cancellation"
  echo "OK: a cancelled producer sends nothing"

proc retriedBodyIsDropped(): Future[void] {.async.} =
  let api = newNavi()
  api.config.timeouts.total = 8_000             # so that it fails rather than hangs
  var got = ""
  let sink = proc(data: seq[byte]): Future[bool] {.async.} =
    got.add bytesToStr(data); return true
  discard await api.get(base & "/endless/sink", sink = sink)
  doAssert got == "recovered", "delivered: " & got
  doAssert (await api.get(base & "/endless/buffered")).body == "recovered"
  echo "OK: the body of a retried response is not waited for"

proc headersFitBody(): Future[void] {.async.} =
  const plain = """{"ok":true}"""
  let api = newNavi()
  proc shown(h: Headers): string =
    h.get("content-encoding", "none") & " " & h.get("content-length", "none")
  proc get(verb: HttpVerb, codings, how: string): Future[(string, string)] {.async.} =
    let url = base & "/coded/200/" & codings
    var got = ""
    let sink = proc(data: seq[byte]): Future[bool] {.async.} =
      got.add bytesToStr(data); return true
    case how
    of "buffered":
      let res = await api.request(verb, url)
      return (res.headers.shown, res.body)
    of "sunk":
      let res = await api.request(verb, url, sink = sink)
      return (res.headers.shown, got)
    else:
      let sr = await api.stream(verb, url)
      let headers = sr.headers.shown
      sr.each(chunk): got.add bytesToStr(chunk)
      return (headers, got)
  for how in ["buffered", "sunk", "streamed"]:
    let size = if how == "buffered": $plain.len else: "none"
    for codings in ["gzip", "gzip,br"]:
      let got = await get(GET, codings, how)
      doAssert got == ("none " & size, plain), how & " " & codings & ": " & got[0]
    # What fetch does not know it leaves as it is. Whether it knows zstd depends on the
    # runtime, so only this is certain: a body with the label is encoded, one without is not.
    for codings in ["gzip,foo", "br,identity"]:
      let unknown = await get(GET, codings, how)
      doAssert unknown == (codings & " 11", plain), how & " unknown: " & unknown[0]
    let zstd = await get(GET, "zstd", how)
    doAssert (zstd[1] == plain) == zstd[0].startsWith("none"), how & " zstd: " & zstd[0]
    let head = await get(HEAD, "gzip", how)
    doAssert head[0].startsWith("gzip ") and head[1] == "", how & " HEAD: " & head[0]
  try:
    discard await api.get(base & "/coded/404/gzip")
    doAssert false, "expected HttpError"
  except HttpError as e:
    doAssert e.response.headers.shown == "none 11" and e.response.body == plain
  echo "OK: the headers are those of the body that is handed out"

proc main() {.async.} =
  await chunkedDelivery()
  await earlyStop()
  await voidForm()
  await retryDeliversFinalOnly()
  await throwNeverCallsSink()
  await cancelledProducer()
  await retriedBodyIsDropped()
  await headersFitBody()
  echo "ALL OK: navi/js response sink"

discard main()
