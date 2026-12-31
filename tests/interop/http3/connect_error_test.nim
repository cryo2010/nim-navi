## Requests that share an HTTP/3 connect which fails each get an error of their own (#618).
## With one for all every `raise` adds to its trace, through which the next has to go. What a
## request raises in the end is the error of the fallback, so this asks for the connection.
## For both async clients: -d:naviChronos selects chronos. Needs no server.
import std/importutils
when defined(naviChronos):
  import pkg/chronos except connect
  import navi/chronos {.all.}
else:
  import std/asyncdispatch
  import navi/asyncdispatch {.all.}
from navi/backend/quic import QuicError
import navi/core/altsvc
from navi/core/request import buildRequest
privateAccess(Navi)

proc main() {.async.} =
  {.cast(gcsafe).}:
    var cfg = initNaviConfig()
    cfg.timeouts.connect = 300
    let api = newNavi(cfg)
    api.altSvc.record("https", "127.0.0.1", 1, "h3=\":9\"; ma=1000")   # nobody is there
    let req = buildRequest(api.config, GET, "https://127.0.0.1:1/")
    var asked: seq[Future[QuicConn]]
    for _ in 1 .. 40: asked.add api.getH3Conn(originKey(req.url), req)
    var errors: seq[ref CatchableError]
    for connecting in asked:
      try: discard await connecting
      except QuicError as e:
        doAssert e.name == "QuicError"
        doAssert e notin errors, "it was raised for another request too"
        errors.add e
    doAssert errors.len == 40
    doAssert errors[^1].getStackTraceEntries.len <= errors[1].getStackTraceEntries.len + 20
    await api.close()
  echo "NAVI HTTP/3 CONNECT ERROR OK"

waitFor main()
