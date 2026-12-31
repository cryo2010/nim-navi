## Which URLs navi/js hands to the runtime, and in what form. Runs under Node, with a
## stand-in for `fetch` that only notes the URL.
import std/strutils
import navi/js

{.emit: """
globalThis.asked = [];
globalThis.fetch = async (url) => { asked.push(url); return new Response("ok"); };
globalThis.WebSocket = class { constructor(url) { asked.push(url); }
  addEventListener() {} };
""".}
proc asked(): cstring {.importjs: "(asked.splice(0).join(' '))".}
proc setPage(url: cstring) {.importjs: "(globalThis.location = {href: #})".}

template refused(call: untyped): string =
  ## Why navi refuses the URL of `call`, which it must do before the runtime sees it.
  block:
    var why = ""
    try: discard await call
    except UrlError as e: why = e.msg
    doAssert asked() == "", "the runtime was asked"
    why

proc main() {.async.} =
  let api = newNavi()
  for url in ["ws://h.test/", "wss://h.test/", "ftp://h.test/", "file:///x"]:
    let want = "unsupported URL scheme '" & url.split(':')[0] & "'"
    doAssert want in refused(api.get(url)), url
    doAssert want in refused(api.stream(GET, url)), url
    doAssert want in refused(api.sse(url)), url
  doAssert "unsupported URL scheme 'ftp'" in refused(api.websocket("ftp://h.test/"))
  doAssert "no host" in refused(api.get("https:///x"))
  doAssert "malformed URL host or port" in refused(api.get("http://h.test:80:80/x"))
  doAssert "CR, LF" in refused(api.get("http://h.test/a\r\nX: 1"))
  doAssert "no scheme" in refused(api.get("/x"))          # `fetch` would dial the host "x"
  doAssert "no scheme" in refused(api.websocket("/x"))

  # `fetch` would go to evil.test, and navi send it the cookies of good.test.
  for host in ["evil.test\\.good.test", "evil.test\\@good.test", "%65vil.test",
               "[fe80::1%25en0]", "u\r\n@good.test", "u:p\n@good.test"]:
    for start in ["http://", "//"]:
      let why = refused(api.get(start & host & "/"))
      doAssert why.len > 0 and "no scheme" notin why, why     # refused for its host
    doAssert refused(api.websocket("ws://" & host & "/")).len > 0

  discard await api.get("HTTPS://h.test/x?q=1")
  doAssert asked() == "https://h.test/x?q=1"
  for (url, dialled) in {"HTTPS://h.test/x": "wsS://h.test/x", "http://h.test/": "ws://h.test/",
                         "WSS://h.test/": "wss://h.test/", "ws://[::1]:8/": "ws://[::1]:8/"}:
    discard api.websocket(url)             # never opens, and `asked` is all that counts
    let got = $asked()
    doAssert got.toLowerAscii == dialled.toLowerAscii, got

  # A WebSocket's URL: joined to `prefixUrl` first, then read as the runtime reads it.
  let prefixed = newNavi()
  prefixed.config.prefixUrl = "https://h.test/v1?k=1"
  for (url, dialled) in {"/chat": "wss://h.test/v1/chat?k=1", "ws://o.test/": "ws://o.test/"}:
    discard prefixed.websocket(url)
    let got = $asked()
    doAssert got == dialled, got
  var why = ""
  try: discard await prefixed.websocket("/a\r\nX: 1")       # the runtime would drop these
  except ValueError as e: why = e.msg
  doAssert "CR, LF" in why and asked() == "", why

  setPage("https://page.test/")                           # now there is a base URL
  discard await api.get("/x?q=1")
  doAssert asked() == "https://page.test/x?q=1"
  # `//` names a host, and a WebSocket has the same base URL (#615).
  for (url, dialled) in {"//o.test/x": "https://o.test/x", "//o.test:8/x": "https://o.test:8/x",
                         "//page.test": "https://page.test/"}:
    discard await api.get(url)
    let got = $asked()
    doAssert got == dialled, got
  setPage("https://page.test/a/b?c")
  for (url, dialled) in {"/x?q=1": "wss://page.test/x?q=1", "x": "wss://page.test/a/x",
                         "//o.test:8/x": "wss://o.test:8/x", "ws://o.test/": "ws://o.test/"}:
    discard api.websocket(url)
    let got = $asked()
    doAssert got == dialled, got
  setPage("http://page.test/")
  discard api.websocket("/x")
  doAssert asked() == "ws://page.test/x"

  setPage("about:blank")
  doAssert "invalid URL" in refused(api.get("/x"))

  # Not only at `newNavi`: ignoring one would send the request around the proxy (#587).
  for unix in [false, true]:
    let late = newNavi()
    if unix: late.config.unixSocket = "/x.sock"
    else: late.config.proxy = "http://p.test:1"
    template refuses(call: untyped) =
      block:
        var why = ""
        try: discard await call
        except ValueError as e: why = e.msg
        doAssert "not supported on the js backend" in why, why
        doAssert asked() == "", "the runtime was asked"
    refuses late.get("http://h.test/")
    refuses late.stream(GET, "http://h.test/")
    refuses late.sse("http://h.test/")
    refuses late.websocket("ws://h.test/")
  echo "all checks passed"

proc onError(p: Future[void]) {.importjs: "#.catch(e => { console.error(e); process.exit(1) })".}
onError main()
