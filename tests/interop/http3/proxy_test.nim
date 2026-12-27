## A configured proxy keeps HTTP/3 off (#483): QUIC goes straight to the origin over
## UDP, around the proxy. Built three ways (sync, -d:useAsync, -d:useChronos) and run
## by run.sh, with a CONNECT proxy on NAVI_H3_PROXY.
import std/[os, strutils]
when defined(useChronos):
  import navi/chronos
  const backend = "chronos"
elif defined(useAsync):
  import navi/asyncdispatch
  const backend = "asyncdispatch"
else:
  import navi
  template await(x: untyped): untyped = x
  const backend = "sync"

template runAll() =
  const url = "https://localhost:4433/"
  var cfg = initNaviConfig()
  cfg.tls.caFile = getEnv("NAVI_H3_CA")
  cfg.http = {H1, H2, H3}
  let direct = newNavi(cfg)
  discard await direct.get(url)                     # learns the Alt-Svc advertisement
  doAssert (await direct.get(url)).httpVersion == "HTTP/3", "the origin must offer h3"

  # `extend` shares what was learned, so only the proxy setting keeps h3 off here.
  cfg.proxy = getEnv("NAVI_H3_PROXY")
  let proxied = direct.extend(cfg)
  for _ in 1 .. 2:
    let r = await proxied.get(url)
    doAssert r.status == 200 and r.httpVersion == "HTTP/2", r.httpVersion
  let s = await proxied.stream.get(url)
  doAssert s.httpVersion == "HTTP/2", s.httpVersion
  s.each(chunk): discard chunk

  cfg.http = {H3}
  let h3only = direct.extend(cfg)
  var msg = ""
  try: discard await h3only.websocket("wss://localhost:4433/ws")
  except CatchableError as e: msg = e.msg
  doAssert "cannot use the configured proxy" in msg, msg
  await direct.close()
  echo backend, ": a proxied client stayed off h3"

when defined(useChronos) or defined(useAsync):
  proc main() {.async.} = runAll()
  waitFor main()
else:
  proc main() = runAll()
  main()
