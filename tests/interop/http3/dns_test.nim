## HTTP/3 to a name whose servers do not answer (#510): the lookup counts against the
## connect's budget, holds up nobody else, and ends when the client is closed. The openers
## of all three backends; the lookup is the one of tests/support_dns.c.
import std/[asyncdispatch, monotimes, strutils, times]
from pkg/chronos import nil
import navi/backend/[api, lifetime, quic, tls_store]
from navi/backend/quic_async import openConnAsync
from navi/backend/quic_chronos import openConnChronos
import navi/core/response as naviresp

{.compile: "../../support_dns.c".}
proc answerDns(on: cint) {.importc: "navi_test_dns_answer", cdecl.}

const port = 1          # nothing listens there
var tls = defaultTls()

template opening(open: untyped): tuple[why: string, ms: int] =
  let start = getMonoTime()
  var why = ""
  try: discard open
  except CatchableError as e: why = $e.name & ": " & e.msg
  (why, (getMonoTime() - start).inMilliseconds.int)

for i in 1 .. 3:
  for (backend, r) in {
      "sync": opening h3Open("silent.test", port, tls = tls, connectMs = 100),
      "asyncdispatch": opening asyncdispatch.waitFor openConnAsync(
        "silent.test", port, "", tls, connectMs = 100),
      "chronos": opening chronos.waitFor openConnChronos(
        "silent.test", port, "", tls, connectMs = 100)}:
    doAssert "timed out after 100 ms" in r.why, backend & ": " & r.why
    doAssert r.ms < 1500, backend & " took " & $r.ms & " ms"
  let missing = opening h3Open("missing.test", port, tls = tls, connectMs = 5000)
  doAssert "could not resolve missing.test: " in missing.why, missing.why

block:                  # closing the client ends the wait
  tls.contextStore = newTlsCtxStore(tls)
  let opened = openConnAsync("silent.test", port, "", tls, connectMs = 60_000)
  let store = tls.contextStore
  sleepAsync(20).addCallback(proc() {.gcsafe.} =
    {.cast(gcsafe).}: closeLifetime(store))
  let r = opening asyncdispatch.waitFor opened
  doAssert "ClientClosedError" in r.why and r.ms < 5000, $r
block:
  tls.contextStore = newTlsCtxStore(tls)
  let store = tls.contextStore
  let opened = openConnChronos("silent.test", port, "", tls, connectMs = 60_000)
  discard chronos.setTimer(chronos.fromNow(chronos.Moment, chronos.milliseconds(20)),
                           proc(udata: pointer) {.gcsafe, raises: [].} =
    {.cast(gcsafe).}: closeLifetime(store))
  let r = opening chronos.waitFor opened
  doAssert "ClientClosedError" in r.why and r.ms < 5000, $r

answerDns(1)
for i in 1 .. 2:        # an answer is used: the failure is that of the handshake now
  let r = opening h3Open("silent.test", port, tls = tls, connectMs = 200)
  doAssert "resolve" notin r.why and r.why.len > 0, r.why
echo "dns_test passed"
