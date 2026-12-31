## Proxy resolution, cached once at construction (issue #361), plus the sync
## backend's establishment budget through an HTTP proxy (issue #452).
##
## Exercises `buildResolvedProxy` + `resolveProxy` directly: opts.proxy
## precedence, the http/https env-var fallback, NO_PROXY exclusions, the
## unixSocket bypass, socks scheme handling, and that a distinct proxy string
## resolves to a distinct cache (the .extend contract).
import unittest, std/[os, monotimes, times, strutils, sequtils, base64]
import navi
import navi/core/[proxy, request, url, headers, h2glue, altsvc]
import navi/proto/[h1, ws]
import navi/core/response  # for the `response.TimeoutError` qualifier
import navi/backend/[api, tunnel]
import ./support

const proxyEnvVars = ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
                      "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"]

proc clearProxyEnv() =
  for n in proxyEnvVars: delEnv(n)

proc resolved(proxy = "", unixSocket = ""): NaviConfigBase =
  ## A base config with its proxy cache built the way `newNavi` builds it.
  result = NaviConfigBase(proxy: proxy, unixSocket: unixSocket)
  result.resolvedProxy = buildResolvedProxy(result)

suite "proxy resolution (cached at construction)":
  setup:
    clearProxyEnv()
  teardown:
    clearProxyEnv()

  test "no proxy configured and no env yields a direct target":
    let cfg = resolved()
    let t = cfg.resolveProxy(parseUrl("http://example.test/"))
    check not t.isSet
    check t.kind == pkHttp

  test "an explicit http proxy is parsed once and reused":
    let cfg = resolved(proxy = "http://user:pass@127.0.0.1:8080")
    let t = cfg.resolveProxy(parseUrl("https://example.test/"))
    check t.isSet
    check t.kind == pkHttp
    check t.host == "127.0.0.1"
    check t.port == 8080
    check t.user == "user"
    check t.pass == "pass"

  test "a socks5 scheme becomes a SOCKS5 target with the default port":
    let cfg = resolved(proxy = "socks5://127.0.0.1")
    let t = cfg.resolveProxy(parseUrl("https://example.test/"))
    check t.kind == pkSocks5
    check t.port == 1080

  test "opts.proxy wins over env vars":
    putEnv("HTTPS_PROXY", "http://env.proxy:3128")
    let cfg = resolved(proxy = "http://explicit.proxy:8080")
    let t = cfg.resolveProxy(parseUrl("https://example.test/"))
    check t.host == "explicit.proxy"
    check t.port == 8080

  test "env fallback selects HTTPS_PROXY for a tls target":
    putEnv("HTTPS_PROXY", "http://secure.proxy:8443")
    putEnv("HTTP_PROXY", "http://plain.proxy:8080")
    let cfg = resolved()
    let t = cfg.resolveProxy(parseUrl("https://example.test/"))
    check t.host == "secure.proxy"
    check t.port == 8443

  test "env fallback selects HTTP_PROXY for a plain target":
    putEnv("HTTPS_PROXY", "http://secure.proxy:8443")
    putEnv("HTTP_PROXY", "http://plain.proxy:8080")
    let cfg = resolved()
    let t = cfg.resolveProxy(parseUrl("http://example.test/"))
    check t.host == "plain.proxy"
    check t.port == 8080

  test "ALL_PROXY is the fallback when no scheme-specific var is set":
    putEnv("ALL_PROXY", "http://all.proxy:9000")
    let cfg = resolved()
    check cfg.resolveProxy(parseUrl("http://example.test/")).host == "all.proxy"
    check cfg.resolveProxy(parseUrl("https://example.test/")).host == "all.proxy"

  test "NO_PROXY excludes a matching host despite a configured proxy":
    putEnv("NO_PROXY", "example.test, .internal")
    let cfg = resolved(proxy = "http://127.0.0.1:8080")
    check not cfg.resolveProxy(parseUrl("https://example.test/")).isSet
    # subdomain of an entry with a leading dot
    check not cfg.resolveProxy(parseUrl("https://api.internal/")).isSet
    # a host not on the list still routes through the proxy
    check cfg.resolveProxy(parseUrl("https://other.test/")).isSet

  test "a NO_PROXY wildcard excludes everything":
    putEnv("no_proxy", "*")
    let cfg = resolved(proxy = "http://127.0.0.1:8080")
    check not cfg.resolveProxy(parseUrl("https://anything.test/")).isSet

  proc direct(noProxy, url: string): bool =
    putEnv("NO_PROXY", noProxy)
    not resolved(proxy = "http://127.0.0.1:8080").resolveProxy(parseUrl(url)).isSet

  test "a NO_PROXY entry with a port excludes that port only":
    check direct("api.test:8443", "https://api.test:8443/")
    check direct("api.test:8443", "https://v1.API.test:8443/")
    check not direct("api.test:8443", "https://api.test/")
    check direct("api.test:443", "https://api.test/")          # the scheme's own port
    check direct("api.test:80", "http://api.test/")
    check not direct("api.test:80", "https://api.test/")
    check direct("10.0.0.1:81", "http://10.0.0.1:81/")
    check not direct("10.0.0.1:81", "http://10.0.0.1/")
    check direct("[::1]:81", "http://[::1]:81/")
    check not direct("[::1]:81", "http://[::1]/")

  test "a NO_PROXY address matches however it is written":
    for entry in ["::1", "[::1]", "0:0:0:0:0:0:0:1", "[0::1]", "::0001"]:
      check direct(entry, "http://[::1]:8080/")
      check not direct(entry, "http://[::2]/")
    check direct("2001:DB8::A", "http://[2001:db8:0::a]/")
    check direct("127.0.0.1", "http://127.0.0.1/")
    check direct("127.0.0.1", "http://[::ffff:127.0.0.1]/")

  test "a NO_PROXY CIDR block matches addresses in it, not names":
    check direct("10.0.0.0/8", "http://10.255.0.1/")
    check not direct("10.0.0.0/8", "http://11.0.0.1/")
    check direct("10.9.9.9/8", "http://10.0.0.1/")             # host bits are ignored
    check direct("192.168.128.0/17", "http://192.168.200.1/")
    check not direct("192.168.128.0/17", "http://192.168.127.1/")
    check direct("0.0.0.0/0", "http://8.8.8.8/")
    check not direct("0.0.0.0/0", "http://[2001:db8::1]/")
    check direct("fd00::/8", "http://[fdff::1]/")
    check direct("[fe80::]/10", "http://[febf::1]/")
    check not direct("fe80::/10", "http://[fec0::1]/")
    check direct("2001:db8::/33", "http://[2001:db8:7fff::1]/")
    check not direct("2001:db8::/33", "http://[2001:db8:8000::1]/")
    check not direct("::/0", "http://10.0.0.1/")
    check not direct("10.0.0.0/8", "http://10.example.test/")

  test "an address is not excluded by an entry that is only the end of it":
    check not direct("0.0.1", "http://127.0.0.1/")
    check not direct(".0.0.1", "http://127.0.0.1/")
    check not direct("1", "http://127.0.0.1/")

  test "NO_PROXY entries may be separated by blanks, and a trailing dot is ignored":
    check direct("a.test b.test,\tc.test ,, d.test.", "http://b.test/")
    check direct("a.test b.test,\tc.test ,, d.test.", "http://c.test/")
    check direct("a.test b.test,\tc.test ,, d.test.", "http://d.test/")
    check direct("d.test", "http://d.test./")

  test "a NO_PROXY entry that makes no sense excludes nothing, and nor does it raise":
    const junk = [":", ":80", "/", "/8", "10.0.0.0/", "10.0.0.0/33", "10.0.0.0/-1",
                  "10.0.0.0/8/8", "10.0.0.0/999999999999", "10.0.0.0/8:80", "::/129",
                  "::1/x", "a.test/8", "a.test:", "a.test:0", "a.test:65536",
                  "a.test:99999999999999999999", "a.test:80x", "a.test:-1", "[", "]", "[]",
                  "[::1", "::1]", "[::1]80", "[::1]:", "[127.0.0.1]", "[a.test]", "::1:80:",
                  "1::2:99999", "*:80", "*.", "**", "...", "\xff\xfe", "http://a.test"]
    for entry in junk:
      for url in ["http://a.test/", "http://10.0.0.1/", "http://127.0.0.1/", "http://[::1]/"]:
        checkpoint entry & " " & url
        check not direct(entry, url)
      check direct(entry & ",b.test", "http://b.test/")        # the others still count

  test "a unixSocket target bypasses proxies entirely":
    putEnv("HTTPS_PROXY", "http://env.proxy:3128")
    let cfg = resolved(unixSocket = "/tmp/navi.sock")
    let t = cfg.resolveProxy(parseUrl("https://example.test/"))
    check t.kind == pkUnix
    check t.host == "/tmp/navi.sock"

  test "distinct proxy strings resolve to distinct caches (extend contract)":
    let a = resolved(proxy = "http://a.proxy:1111")
    let b = resolved(proxy = "http://b.proxy:2222")
    check a.resolveProxy(parseUrl("http://x.test/")).host == "a.proxy"
    check b.resolveProxy(parseUrl("http://x.test/")).host == "b.proxy"
    check a.resolvedProxy != b.resolvedProxy

  test "the cache is reused across many resolutions (no per-call env read)":
    putEnv("HTTP_PROXY", "http://cached.proxy:8080")
    let cfg = resolved()
    let first = cfg.resolveProxy(parseUrl("http://example.test/"))
    # Change the env AFTER construction: a cached resolver must not observe it.
    putEnv("HTTP_PROXY", "http://changed.proxy:9999")
    let second = cfg.resolveProxy(parseUrl("http://example.test/"))
    check first.host == "cached.proxy"
    check second.host == "cached.proxy"

  test "an invalid proxy port raises at construction, not per request":
    expect ValueError:
      discard resolved(proxy = "http://127.0.0.1:notaport")

suite "sync establishment through a proxy is bounded by one wall clock (#452)":
  test "a trickling CONNECT reply trips the connect timeout, not the head cap":
    # The proxy answers the CONNECT one byte every 100 ms. SO_RCVTIMEO is a
    # PER-SYSCALL timeout, so each byte used to restart the 300 ms window and the
    # loop could only end at the 16 KiB head cap -- 16384 x 300 ms of wall clock.
    # These 39 bytes alone would take ~3.9 s; the budget is 300 ms.
    var port = 0
    var th: Thread[TrickleCtx]
    startTrickleProxy(th, port, "HTTP/1.1 200 Connection established\r\n\r\n", 100)
    var cfg = initNaviConfig()
    cfg.proxy = "http://127.0.0.1:" & $port
    cfg.timeouts.connect = 300
    cfg.retry.limit = 0                      # one attempt: measure one budget
    let api = newNavi(cfg)
    let t0 = getMonoTime()
    var raised = "none"
    try:
      discard api.get("https://tunnel.test/")   # https: the proxy gets a CONNECT
    except response.TimeoutError:
      raised = "timeout"
    except CatchableError as e:
      raised = "other:" & $e.name
    let elapsed = (getMonoTime() - t0).inMilliseconds.int
    check raised == "timeout"
    check elapsed < 1500
    joinThread(th)

suite "proxy URL parsing (#483)":
  setup:
    clearProxyEnv()
  teardown:
    clearProxyEnv()
    delEnv("REQUEST_METHOD")

  proc target(proxy: string): ProxyTarget =
    resolved(proxy = proxy).resolveProxy(parseUrl("https://example.test/"))

  proc refusal(proxy: string): string =
    ## The message `proxy` is refused with at construction, or "" if it is accepted.
    try: discard resolved(proxy = proxy)
    except ValueError as e: return e.msg

  test "an https:// proxy is spoken to over TLS, on port 443 by default":
    when defined(ssl):
      let t = target("https://proxy.test")
      check t.kind == pkHttp
      check t.tls
      check t.host == "proxy.test"
      check t.port == 443
      check target("HTTPS://proxy.test:8443").tls
      check target("HTTPS://proxy.test:8443").port == 8443
    else:
      check "-d:ssl" in refusal("https://proxy.test")
    check not target("http://proxy.test").tls
    check target("http://proxy.test").port == 80
    check not target("socks5://proxy.test").tls

  test "an unknown scheme is refused instead of read as a cleartext proxy":
    for url in ["htps://proxy.test:3128", "socks4://proxy.test", "ftp://proxy.test",
                "://proxy.test", "quic://proxy.test"]:
      check "unsupported proxy URL scheme" in refusal(url)

  test "host:port without a scheme is an http proxy, not silently no proxy":
    let t = target("proxy.test:3128")
    check t.isSet and t.kind == pkHttp and not t.tls
    check t.host == "proxy.test"
    check t.port == 3128
    check target("us%20er:pw@proxy.test:3128/").user == "us er"
    check target("127.0.0.1").host == "127.0.0.1"

  test "a proxy setting that names no usable host or port is refused":
    for url in ["http://", "http://:3128", "http:///path", "   ", "http://user@",
                "http://proxy.test:0", "http://proxy.test:65536", "http://proxy.test:-1",
                "http://proxy.test:99999999999999999999", "http://::1:3128",
                "http://[::1", "http://[::1]3128", "http://pro xy.test",
                "http://[fe80::1%25en0]:3128", "socks5://[fe80::1%en0]",
                "http://proxy.test\r\nx:1", "proxy.test/path", "http:proxy.test:3128"]:
      checkpoint url
      check refusal(url).len > 0

  test "an IPv6 proxy address loses its brackets for dialling":
    let t = target("http://[::1]:3128")
    check t.host == "::1"
    check t.port == 3128
    check target("http://[2001:db8::1]").port == 80

  test "credentials are percent-decoded, '+' stays, and the last '@' ends them":
    let t = target("http://us%20er:p%40ss%3Aw%2Frd+x@proxy.test")
    check t.user == "us er"
    check t.pass == "p@ss:w/rd+x"
    check target("http://a@b:c@proxy.test").user == "a@b"
    check target("http://a@b:c@proxy.test").host == "proxy.test"
    let bare = target("http://user@proxy.test")
    check bare.user == "user" and bare.pass == ""
    check target("http://:onlypass@proxy.test").pass == "onlypass"

  test "a user name with a colon cannot be sent as Basic credentials":
    check "colon" in refusal("http://a%3Ab:c@proxy.test")
    check refusal("socks5://a%3Ab:c@proxy.test") == ""    # RFC 1929 has no such limit

  test "no error quotes the credentials":
    for url in ["http://user:hun/ter2@proxy.test", "http://user:hunter2@proxy.test:x",
                "user:hunter2://proxy.test", "http://user:hunter2@", "hunter2 ://x",
                "http://us%3Aer:hunter2@proxy.test", "ftp://user:hunter2@proxy.test"]:
      let msg = refusal(url)
      checkpoint url & " -> " & msg
      check msg.len > 0
      check "hunter2" notin msg and "ter2" notin msg

  test "a bad environment variable is named, and an empty one means no proxy":
    putEnv("https_proxy", "nope://proxy.test")
    check "https_proxy" in refusal("")
    putEnv("https_proxy", "")
    putEnv("ALL_PROXY", "http://all.proxy")
    check not target("").isSet

  test "HTTP_PROXY is ignored in a CGI process (httpoxy)":
    putEnv("REQUEST_METHOD", "GET")
    putEnv("HTTP_PROXY", "http://attacker.test")
    let plain = parseUrl("http://example.test/")
    check not resolved().resolveProxy(plain).isSet
    when not defined(windows):               # there the two names are one variable
      putEnv("http_proxy", "http://ours.test")
      check resolved().resolveProxy(plain).host == "ours.test"
    delEnv("REQUEST_METHOD")
    putEnv("HTTP_PROXY", "http://ours.test")
    check resolved().resolveProxy(plain).host == "ours.test"

suite "proxy credentials on the wire (#483)":
  setup:
    clearProxyEnv()
  teardown:
    clearProxyEnv()

  type Routed = object
    rq: Request
    auth: string        ## what the connection to the proxy keeps

  proc route(r: var Routed, cfg: NaviConfigBase) =
    let proxy = cfg.resolveProxy(r.rq.url)
    r.rq.applyProxy(proxy)
    r.auth = proxy.absoluteFormAuth(r.rq.url.isTls)

  proc routed(proxy, url: string, headers = initHeaders()): Routed =
    result.rq = Request(verb: GET, url: parseUrl(url), headers: headers)
    result.route(resolved(proxy = proxy))

  proc head(r: Routed): string = serializeHead(r.rq, proxyAuth = r.auth)

  proc fieldsNamed(r: Routed, name: string): seq[string] =
    for line in r.head.split("\r\n"):
      if line.toLowerAscii.startsWith(name & ":"): result.add line

  proc withAuth(): Headers =
    result = initHeaders()
    result["Proxy-Authorization"] = "Bearer mine"

  test "an http target through an http proxy carries Basic credentials":
    let rq = routed("http://us%20er:p%40ss@proxy.test", "http://x.test/a")
    check rq.head.startsWith("GET http://x.test/a HTTP/1.1\r\n")
    check rq.fieldsNamed("proxy-authorization") ==
      @["Proxy-Authorization: Basic " & encode("us er:p@ss")]

  test "an empty password and an empty user name are still sent":
    check routed("http://user@p.test", "http://x.test/").fieldsNamed(
      "proxy-authorization") == @["Proxy-Authorization: Basic " & encode("user:")]
    check routed("http://:pw@p.test", "http://x.test/").fieldsNamed(
      "proxy-authorization") == @["Proxy-Authorization: Basic " & encode(":pw")]
    check routed("http://p.test", "http://x.test/").fieldsNamed(
      "proxy-authorization").len == 0

  test "the caller's own field wins, and there is only one":
    check routed("http://u:p@p.test", "http://x.test/", withAuth()).fieldsNamed(
      "proxy-authorization") == @["Proxy-Authorization: Bearer mine"]

  test "nothing is sent where the origin would read it":
    # Inside a CONNECT or SOCKS5 tunnel, and with no proxy at all.
    for (proxy, url) in [("http://u:p@p.test", "https://x.test/"),
                         ("socks5://u:p@p.test", "http://x.test/"),
                         ("socks5://u:p@p.test", "https://x.test/"),
                         ("", "http://x.test/")]:
      checkpoint proxy & " " & url
      let rq = routed(proxy, url, withAuth())
      check rq.fieldsNamed("proxy-authorization").len == 0
      check rq.head.startsWith("GET / HTTP/1.1\r\n")

  test "a request moved to another route loses the previous route's credentials":
    # What a redirect from a proxied host to a NO_PROXY one does.
    putEnv("NO_PROXY", "direct.test")
    let cfg = resolved(proxy = "http://u:p@p.test")
    var r = Routed(rq: Request(verb: GET, url: parseUrl("http://x.test/"),
                               headers: initHeaders()))
    r.route(cfg)
    check r.fieldsNamed("proxy-authorization").len == 1
    r.rq.url = parseUrl("http://direct.test/")
    r.route(cfg)
    check r.fieldsNamed("proxy-authorization").len == 0

  test "a request does not hold the proxy's credentials":
    # `Request` is what a middleware sees and logs, by whatever means.
    delEnv("NO_PROXY")
    let r = routed("http://user:hunter2@p.test", "http://x.test/")
    check r.rq.absoluteForm
    let secret = encode("user:hunter2")
    check secret in r.head
    for shown in [$r.rq, repr(r.rq)]:
      check secret notin shown
      check "hunter2" notin shown

  test "h2, h3 and the WebSocket handshakes drop a caller-set Proxy-Authorization":
    let rq = Request(verb: GET, url: parseUrl("https://x.test/"), headers: withAuth())
    for (k, _) in h2HeaderList(rq): check k != "proxy-authorization"
    for (k, _) in h2ConnectHeaderList(rq.url, "websocket", withAuth()):
      check k != "proxy-authorization"
    for (k, _) in h3HeaderList(rq): check k != "proxy-authorization"
    for (k, _) in wsExtraFields(withAuth()): check k != "proxy-authorization"
    check "bearer mine" notin
      upgradeRequest(parseUrl("ws://x.test/"), "key", withAuth()).toLowerAscii

  test "it is refused as a trailer field":
    check "proxy-authorization" in forbiddenTrailerNames

  test "IPv6 authorities keep their brackets on h2 and in a WebSocket handshake":
    let url = parseUrl("https://[::1]:8443/")
    var authority = ""
    for (k, v) in h2HeaderList(Request(verb: GET, url: url, headers: initHeaders())):
      if k == ":authority": authority = v
    check authority == "[::1]:8443"
    check "Host: [::1]:8443\r\n" in upgradeRequest(url, "key", initHeaders())

suite "proxy routing decisions (#483)":
  setup:
    clearProxyEnv()
  teardown:
    clearProxyEnv()

  let secure = parseUrl("https://example.test/")
  let plain = parseUrl("http://example.test/")

  test "connections are pooled per route":
    # A pooled connection must never serve a request meant for another proxy,
    # another proxy scheme or other proxy credentials.
    let routes = ["", "http://p.test:3128", "http://q.test:3128", "http://p.test:3129",
                  "http://u:p@p.test:3128", "http://u:q@p.test:3128",
                  "socks5://p.test:3128"]
    var keys: seq[string]
    for r in routes: keys.add secure.connKey(resolved(proxy = r).resolveProxy(secure))
    when defined(ssl):
      keys.add secure.connKey(resolved(proxy = "https://p.test:3128").resolveProxy(secure))
    check deduplicate(keys).len == keys.len
    check keys[0] == originKey(secure)       # a direct one keeps the plain origin key
    check secure.connKey(resolved(proxy = "http://P.test:3128").resolveProxy(secure)) == keys[1]

  test "the pool key never holds the password":
    let key =
      secure.connKey(resolved(proxy = "http://user:hunter2@p.test").resolveProxy(secure))
    check "hunter2" notin key and "user" notin key

  test "http/3 is off for a target that has a proxy or a Unix socket":
    putEnv("NO_PROXY", "direct.test")
    check resolved().allowsH3(secure)
    let cfg = resolved(proxy = "http://p.test")
    check not cfg.allowsH3(secure)
    check cfg.allowsH3(parseUrl("https://direct.test/"))
    check not resolved(unixSocket = "/tmp/navi.sock").allowsH3(secure)

  test "a WebSocket gets a tunnel for ws:// as well as wss://":
    let cfg = resolved(proxy = "http://p.test")
    check cfg.tunnelProxy(plain).usesConnect(isTls = false)
    check not cfg.tunnelProxy(plain).usesAbsoluteForm(isTls = false)
    check cfg.resolveProxy(plain).usesAbsoluteForm(isTls = false)
    check not cfg.resolveProxy(plain).usesConnect(isTls = false)
    check not resolved().tunnelProxy(plain).usesConnect(isTls = false)
    let socks = resolved(proxy = "socks5://p.test")
    check not socks.tunnelProxy(plain).usesConnect(isTls = false)

  test "the policy for the proxy hop leaves the target's settings out":
    var cfg = TlsConfig(caFile: "ca.pem", caBundle: "PEM", insecureSkipVerify: true,
                        pinnedKeys: @["pin"], certFile: "me.pem", keyFile: "me.key",
                        password: "secret", pkcs12File: "me.p12", minVersion: tls13)
    cfg.verifyCallback = proc(leafDer: string): bool = false
    let hop = proxyTlsConfig(cfg)
    check hop == TlsConfig(caFile: "ca.pem", caBundle: "PEM", minVersion: tls13)

suite "CONNECT request and reply (#483)":
  test "an IPv6 target is bracketed in the CONNECT request":
    var port = 0
    var seen: SharedText
    var th: Thread[TrickleCtx]
    startTrickleProxy(th, port, "HTTP/1.1 403 \x1b[31mno\r\n\r\n", 0, seen = addr seen)
    var cfg = initNaviConfig()
    cfg.proxy = "http://127.0.0.1:" & $port
    cfg.retry.limit = 0
    let api = newNavi(cfg)
    defer: api.close()
    var msg = ""
    try: discard api.get("https://[::1]:8443/")
    except CatchableError as e: msg = e.msg
    joinThread(th)
    check seen.take().startsWith("CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n")
    check "proxy CONNECT failed: HTTP/1.1 403 ?[31mno" in msg   # no terminal escape

  test "ws:// through an http proxy asks for a tunnel":
    var port = 0
    var seen: SharedText
    var th: Thread[TrickleCtx]
    startTrickleProxy(th, port, "HTTP/1.1 407 no\r\n\r\n", 0, seen = addr seen)
    var cfg = initNaviConfig()
    cfg.proxy = "http://u:p@127.0.0.1:" & $port
    let api = newNavi(cfg)
    defer: api.close()
    expect CatchableError: discard api.websocket("ws://ws.test/chat")
    joinThread(th)
    let head = seen.take()
    check head.startsWith("CONNECT ws.test:80 HTTP/1.1\r\n")
    check "Proxy-Authorization: Basic " & encode("u:p") in head

type Scripted = ref object
  ## A proxy that sends `reply`, `step` bytes at a time, whatever it is sent.
  reply: string
  step, taken: int
  endless: bool

proc sockWrite(s: Scripted, data: string) = discard
proc sockReadSome(s: Scripted, max: int): string =
  if s.endless: return s.reply
  result = s.reply[s.taken ..< min(s.taken + min(s.step, max), s.reply.len)]
  s.taken += result.len

proc tunnel(s: Scripted): string =
  ## Why there is no tunnel, or "".
  template await(x: untyped): untyped = x
  try: proxyConnectDriver(s, "x.test", 443, "", "")
  except CatchableError as e: result = e.msg

suite "interim replies to a CONNECT (#512)":
  const
    interim = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n"
    ok = "HTTP/1.1 200 OK\r\n\r\n"

  test "the reply after them should decide, however it is split up":
    for step in [1, 3, 7, 1024]:
      check Scripted(reply: interim & ok, step: step).tunnel() == ""
      check "403 no" in Scripted(reply: interim & "HTTP/1.1 403 no\r\n\r\n",
                                 step: step).tunnel()

  test "what follows the final reply should still be refused":
    check "3 bytes after" in Scripted(reply: interim & ok & "abc", step: 1024).tunnel()

  test "101 should not count as one":
    check "101 Switching" in Scripted(step: 1024,
      reply: "HTTP/1.1 101 Switching Protocols\r\n\r\n" & ok).tunnel()

  test "a proxy that never gets to the final reply should be given up":
    check "exceeded" in Scripted(reply: interim, endless: true).tunnel()
    check "closed the connection" in Scripted(reply: interim, step: 1024).tunnel()
