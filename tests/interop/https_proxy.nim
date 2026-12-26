## https:// proxies on every native backend (#483). Driven by https_proxy.sh, which
## makes the certificates and starts https_proxy_servers.py. Built three ways, like
## host_verify.nim: plain (sync), -d:useAsync, -d:useChronos.
##
## The proxy is `localhost` and the target `127.0.0.1`; each certificate is valid for
## its own name only. What a server was sent is read back from its event log.
import std/[os, strutils, base64, monotimes, times]
from std/openssl import getOpenSSLVersion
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

let libre = getOpenSSLVersion() == 0x20000000
when defined(naviHpLibre):
  # Built without navi's rpaths. OpenSSL may still be found, by DYLD_LIBRARY_PATH say.
  if not libre:
    echo "SKIP: this build does not load LibreSSL"
    quit 0

const
  creds = "us%20er:p%40ss%3Aw%2Frd@"      # "us er" / "p@ss:w/rd"
  auth = "Basic dXMgZXI6cEBzczp3L3Jk"
  bigLen = 5 * 1024 * 1024 + 7

proc big(): string =
  result = newString(bigLen)
  for i in 0 ..< bigLen: result[i] = char(i mod 251)

proc adler32(s: string): string =
  ## The checksum the servers answer an upload with.
  var a = 1
  var b = 0
  for c in s:
    a = (a + ord(c)) mod 65521
    b = (b + a) mod 65521
  $(b shl 16 or a)

template must(cond: bool, why = "") =
  ## `doAssert` as a catchable error, so that one failed check does not end the run.
  if not cond: raise newException(ValueError, astToStr(cond) & ": " & why)

proc port(name: string): string = getEnv("NAVI_HP_" & name)

proc events(server: string): seq[string] =
  ## What `server` has logged, one "event detail" per entry.
  for line in readFile(getEnv("NAVI_HP_LOG")).splitLines:
    if line.startsWith(server & " "): result.add line[server.len + 1 .. ^1]

proc heads(server: string): seq[string] =
  for e in events(server):
    if e.startsWith("head "): result.add decode(e["head ".len .. ^1])

proc cfgFor(proxy: string, scheme = "https", login = creds): NaviConfig =
  result = initNaviConfig()
  result.proxy = scheme & "://" & login & "localhost:" & port(proxy)
  result.tls.caFile = getEnv("NAVI_HP_PKI") / "ca.crt"
  result.throwHttpErrors = false
  result.retry.limit = 0

template runAll() =
  var passed = 0
  var failures: seq[string]
  let
    origin = "https://127.0.0.1:" & port("ORIGIN")
    originH2 = "https://127.0.0.1:" & port("ORIGIN_H2")
    plain = "http://127.0.0.1:" & port("HTTP")
    pki = getEnv("NAVI_HP_PKI")

  template check(label: string, cond: untyped) =
    block:
      try:
        if cond: inc passed
        else: (failures.add label; echo "FAIL ", label)
      except CatchableError as e:
        failures.add label
        echo "FAIL ", label, "  (", e.name, ": ", e.msg, ")"

  template failure(cfg: NaviConfig, url: string): string =
    ## The message a GET fails with ("" if it succeeds). It never holds the password.
    var msg = ""
    let c = newNavi(cfg)
    try: discard await c.get(url)
    except CatchableError as e: msg = e.msg
    await c.close()
    must "p@ss" notin msg and "p%40ss" notin msg and auth[6 .. ^1] notin msg,
      "the error quotes the credentials"
    msg

  template with(cfg: NaviConfig, client, body: untyped) =
    let client = newNavi(cfg)
    try: body
    finally: await client.close()

  # --- reaching a target ---------------------------------------------------
  check "an https target over h1: TLS inside the proxy's TLS":
    let seen = heads("proxy").len
    with(cfgFor("PROXY"), api):
      let r = await api.get(origin & "/echo")
      must r.status == 200 and "GET /echo HTTP/1.1" in r.body, r.body
      must "proxy-authorization" notin r.body.toLowerAscii, "credentials reached the origin"
      # The connection is reused: a second request needs no second CONNECT.
      must (await api.get(origin & "/again")).status == 200
    let h = heads("proxy")[seen .. ^1]
    must h.len == 1, $h.len & " heads"
    must h[0].startsWith("CONNECT 127.0.0.1:" & port("ORIGIN") & " HTTP/1.1\r\n"), h[0]
    must ("Proxy-Authorization: " & auth & "\r\n") in h[0], h[0]
    true

  check "the proxy is offered its own name, no ALPN and no client certificate":
    var cfg = cfgFor("PROXY")
    cfg.tls.certFile = pki / "client.pem"
    cfg.tls.keyFile = pki / "client.key"
    with(cfg, api): must (await api.get(origin & "/")).status == 200
    let atProxy = events("proxy")
    var tls = ""
    for e in atProxy:
      if e.startsWith("tls "): tls = e
    must tls.startsWith("tls sni=localhost alpn=None no-cert"), tls
    # ... while the target does get the certificate, inside the tunnel.
    var atOrigin = ""
    for e in events("origin"):
      if e.startsWith("tls "): atOrigin = e
    must atOrigin.startsWith("tls http/1.1 cert"), atOrigin
    true

  check "stream() sends 5 MiB while it reads, on every route":
    # The checksum shows that all of it came, in order. `plain` is asked for by the proxy
    # itself, which must be given the credentials with the head.
    for target in [origin, originH2, plain]:
      with(cfgFor("PROXY"), api):
        let all = big()
        var at = 0
        let source: BodyProducer = proc(): string {.closure, raises: [CatchableError].} =
          result = all.substr(at, at + 99_999)
          at += result.len
        let sr = await api.stream(POST, target & "/", body = source)
        var got = ""
        while true:
          let c = await sr.readChunk()
          if c.len == 0: break
          got.add c
        must got == $bigLen & " " & adler32(big()), target & ": " & got
        must sr.bodySent
    true

  check "an https target over h2, 5 MiB down and up":
    with(cfgFor("PROXY"), api):
      let r = await api.get(originH2 & "/")
      must r.httpVersion == "HTTP/2", r.httpVersion
      must r.body == big(), "download differs, " & $r.body.len & " bytes"
      let up = await api.request(POST, originH2 & "/", body = big())
      must up.body == $bigLen & " " & adler32(big()), up.body
    true

  check "5 MiB down over h1, buffered and streamed":
    with(cfgFor("PROXY"), api):
      must (await api.get(origin & "/big")).body == big()
      let s = await api.stream.get(origin & "/big")
      var got = ""
      s.each(chunk): got.add chunk
      must got == big()
    true

  check "5 MiB streamed up over h1":
    with(cfgFor("PROXY"), api):
      let data = big()
      var off = 0
      let r = await api.request(POST, origin & "/up", body = BodyProducer(proc(): string =
        let n = min(100_000, data.len - off)
        result = data[off ..< off + n]
        off += n))
      must r.body == $bigLen & " " & adler32(data), r.body
    true

  check "an http target in absolute form, with the credentials, over the proxy's TLS":
    let seen = events("proxy").len
    with(cfgFor("PROXY"), api):
      for i in 1 .. 2:                          # the second one on a pooled connection
        let r = await api.get("http://target.invalid/abs" & $i)
        must r.body.startsWith("GET http://target.invalid/abs" & $i & " HTTP/1.1\r\n"), r.body
        must ("Proxy-Authorization: " & auth & "\r\n") in r.body, r.body
      must (await api.get("http://target.invalid/big")).body == big()
    var conns = 0
    for e in events("proxy")[seen .. ^1]:
      if e == "raw": inc conns
    must conns == 1, $conns & " connections"
    true

  when backend == "sync":            # `parallel` exists there only
    check "parallel() writes the absolute form and the credentials as well":
      with(cfgFor("PROXY"), api):
        for r in await api.parallel(@["http://target.invalid/p1", "http://target.invalid/p2"]):
          must r.body.startsWith("GET http://target.invalid/p"), r.body
          must ("Proxy-Authorization: " & auth & "\r\n") in r.body, r.body
        for r in await api.parallel(@[origin & "/p1", originH2 & "/"]):
          must r.status == 200
          must "proxy-authorization" notin r.body.toLowerAscii, "credentials reached the origin"
      true

  check "ws:// and wss:// go through a CONNECT tunnel":
    let seen = heads("proxy").len
    with(cfgFor("PROXY"), api):
      for url in ["wss://127.0.0.1:" & port("ORIGIN"), "ws://127.0.0.1:" & port("HTTP")]:
        let ws = await api.websocket(url & "/ws")
        for size in [5, 70_000]:
          await ws.send(repeat('w', size))
          must (await ws.receive()).data == repeat('w', size)
        await ws.close()
    let h = heads("proxy")[seen .. ^1]
    must h.len == 2 and h[0].startsWith("CONNECT ") and h[1].startsWith("CONNECT "), $h
    for server in ["http", "origin"]:
      for head in heads(server):
        must "proxy-authorization" notin head.toLowerAscii, server & " saw credentials"
    true

  check "server-sent events":
    with(cfgFor("PROXY"), api):
      for base in [origin, "http://target.invalid"]:
        let s = await api.sse(base & "/events", reconnect = false)
        var got: seq[string]
        s.each(ev): got.add ev.data
        await s.close()
        must got == @["one", "two"], base & " " & $got
    true

  check "both sessions resume, each with its own peer":
    let atProxy = events("proxy").len
    let atOrigin = events("origin").len
    with(cfgFor("PROXY"), api):
      for _ in 1 .. 2:
        # `Connection: close` forces a second connection, hence a second handshake.
        must (await api.get(origin & "/until-close")).body.len == 100_000
    var tls: seq[string]
    for e in events("proxy")[atProxy .. ^1]:
      if e.startsWith("tls "): tls.add e.splitWhitespace[^1]
    for e in events("origin")[atOrigin .. ^1]:
      if e.startsWith("tls "): tls.add e.splitWhitespace[^1]
    must tls == @["full", "resumed", "full", "resumed"], $tls
    true

  # Without h2 neither hop offers ALPN, so only the store's key keeps their contexts apart.
  for proxyFirst in [true, false]:
    check "without h2 the proxy gets no client certificate, dialled first=" & $proxyFirst:
      putEnv("NO_PROXY", if proxyFirst: "" else: "127.0.0.1")
      var cfg = cfgFor("PROXY")
      cfg.http = {H1}
      cfg.tls.certFile = pki / "client.pem"
      cfg.tls.keyFile = pki / "client.key"
      let atProxy = events("proxy").len
      let atOrigin = events("origin").len
      with(cfg, api):
        delEnv("NO_PROXY")
        must (await api.get(origin & "/")).status == 200
        must (await api.get("http://target.invalid/")).status == 200
      for (server, start, want) in [("proxy", atProxy, "no-cert"),
                                    ("origin", atOrigin, "cert")]:
        var seen = 0
        for e in events(server)[start .. ^1]:
          if e.startsWith("tls "):
            inc seen
            must e.splitWhitespace[^2] == want, server & ": " & e
        must seen > 0, server & " was not dialled"
      true

  check "insecureSkipVerify without h2 does not reach the proxy, dialled second":
    putEnv("NO_PROXY", "127.0.0.1")
    var cfg = cfgFor("SELF_SIGNED")
    cfg.http = {H1}
    cfg.tls.insecureSkipVerify = true
    var msg = ""
    let seen = events("self_signed").len
    with(cfg, api):
      delEnv("NO_PROXY")
      must (await api.get(origin & "/")).status == 200
      try: discard await api.get("http://target.invalid/")
      except CatchableError as e: msg = e.msg
    must "the proxy's certificate was refused" in msg, msg
    # During the handshake, not by the second look at the finished one.
    os.sleep(50)
    let atProxy = events("self_signed")[seen .. ^1]
    must "raw" in atProxy, $atProxy
    for e in atProxy: must not e.startsWith("tls "), e
    true

  check "a session made with the proxy is not offered to the same host as a target":
    for proxyFirst in [true, false]:
      putEnv("NO_PROXY", "localhost")
      var cfg = cfgFor("PROXY")
      cfg.http = {H1}
      let seen = events("proxy").len
      with(cfg, api):
        delEnv("NO_PROXY")
        for viaProxy in [proxyFirst, not proxyFirst]:
          discard await api.get(if viaProxy: "http://target.invalid/"
                                else: "https://localhost:" & port("PROXY") & "/")
      var tls: seq[string]
      for e in events("proxy")[seen .. ^1]:
        if e.startsWith("tls "): tls.add e.splitWhitespace[^1]
      must tls == @["full", "full"], $tls
    true

  # --- refusing the proxy --------------------------------------------------
  for (server, reason) in [("EXPIRED", "certificate has expired"),
                           ("WRONG_NAME", "ostname mismatch"),
                           ("UNTRUSTED_ROOT", "self signed certificate in certificate chain"),
                           ("SELF_SIGNED", "self signed certificate")]:
    for target in [origin & "/", "http://target.invalid/"]:
      for insecure in [false, true]:
        check "proxy " & server & ", " & target & ", insecureSkipVerify=" & $insecure:
          var cfg = cfgFor(server)
          cfg.tls.insecureSkipVerify = insecure   # describes the target only
          let msg = failure(cfg, target)
          # OpenSSL 3 says "self-signed", LibreSSL and OpenSSL 1.1 "self signed". LibreSSL
          # does not look for a certificate that is no CA among the trusted ones.
          let worded = msg.replace("self-signed", "self signed")
          must "the proxy's certificate was refused" in msg and "localhost" in msg, msg
          must reason in worded or
            libre and server == "SELF_SIGNED" and "unable to get local issuer" in msg, msg
          true
    check "proxy " & server & " never saw a request byte":
      os.sleep(50)
      let name = server.toLowerAscii
      must "raw" in events(name)              # it was dialled
      must heads(name).len == 0, "it read a request: " & $heads(name)
      true

  check "a proxy that does not speak TLS is an error, not a cleartext fallback":
    let before = events("plain_proxy").len
    let msg = failure(cfgFor("PLAIN_PROXY"), origin & "/")
    must "TLS to the proxy failed" in msg, msg
    must heads("plain_proxy").len == 0
    must events("plain_proxy").len > before
    true

  # --- the target's own checks still hold inside the tunnel ----------------
  check "a target certificate for the proxy's name is refused":
    let msg = failure(cfgFor("PROXY"), "https://127.0.0.1:" & port("ORIGIN_BAD") & "/")
    must "proxy's" notin msg and "mismatch" in msg and "127.0.0.1" in msg, msg
    true

  check "an expired target certificate is refused, and insecureSkipVerify covers it":
    let url = "https://127.0.0.1:" & port("ORIGIN_EXPIRED") & "/"
    let msg = failure(cfgFor("PROXY"), url)
    must "expired" in msg and "proxy's" notin msg, msg
    var cfg = cfgFor("PROXY")
    cfg.tls.insecureSkipVerify = true
    with(cfg, api): must (await api.get(url)).status == 200
    true

  check "a pin is enforced on the target and never applied to the proxy":
    var cfg = cfgFor("PROXY")
    cfg.tls.pinnedKeys = @[getEnv("NAVI_HP_TARGET_PIN")]
    with(cfg, api): must (await api.get(origin & "/")).status == 200
    cfg.tls.pinnedKeys = @[getEnv("NAVI_HP_PROXY_PIN")]
    must failure(cfg, origin & "/").len > 0
    true

  check "the verify callback sees the target only":
    let calls = new(seq[string])
    var cfg = cfgFor("PROXY")
    cfg.tls.verifyCallback = proc(leafDer: string): bool =
      calls[].add leafDer
      true
    with(cfg, api): must (await api.get(origin & "/")).status == 200
    var pem = readFile(pki / "target.pem").strip.splitLines
    must calls[].len == 1 and calls[][0] == decode(pem[1 .. ^2].join), $calls[].len
    true

  # --- credentials ---------------------------------------------------------
  check "a cleartext http proxy gets the credentials for an http target":
    with(cfgFor("PLAIN_PROXY", "http"), api):
      let r = await api.get("http://target.invalid/x")
      must ("Proxy-Authorization: " & auth & "\r\n") in r.body, r.body
    true

  check "a redirect to a NO_PROXY host leaves the credentials behind":
    putEnv("NO_PROXY", "127.0.0.1")
    let cfg = cfgFor("PROXY")
    with(cfg, api):
      let r = await api.get("http://target.invalid/to/" &
                            encode(plain & "/direct", safe = true))
      delEnv("NO_PROXY")
      must r.body.startsWith("GET /direct HTTP/1.1\r\n"), r.body
      must "proxy-authorization" notin r.body.toLowerAscii, r.body
    true

  check "a caller-set Proxy-Authorization reaches the proxy only":
    with(cfgFor("PLAIN_PROXY", "http", login = ""), api):
      var h = initHeaders()
      h["Proxy-Authorization"] = "Bearer mine"
      let viaProxy = await api.get("http://target.invalid/x", headers = h)
      must "Proxy-Authorization: Bearer mine\r\n" in viaProxy.body, viaProxy.body
      let tunnelled = await api.get(origin & "/x", headers = h)
      must "bearer mine" notin tunnelled.body.toLowerAscii, tunnelled.body
    true

  # --- proxies that misbehave ----------------------------------------------
  check "a 407 to the CONNECT is reported with its status line":
    let msg = failure(cfgFor("DENY"), origin & "/")
    must "proxy CONNECT failed" in msg and "407" in msg, msg
    true

  check "junk instead of a CONNECT reply is an error without raw control bytes":
    let msg = failure(cfgFor("JUNK"), origin & "/")
    must "proxy CONNECT failed" in msg and '\x1b' notin msg and '\0' notin msg, msg
    true

  check "a proxy that closes instead of answering is an error":
    failure(cfgFor("EOF"), origin & "/").len > 0

  for server in ["STALL_TLS", "STALL_CONNECT", "STALL_INNER", "TRICKLE"]:
    check "timeouts.connect bounds a proxy that does " & server:
      var cfg = cfgFor(server)
      cfg.timeouts.connect = 700
      let c = newNavi(cfg)
      let t0 = getMonoTime()
      var timedOut = false
      try: discard await c.get(origin & "/")
      except TimeoutError: timedOut = true
      let ms = (getMonoTime() - t0).inMilliseconds
      await c.close()
      must timedOut and ms >= 600 and ms < 4000, $timedOut & " after " & $ms & " ms"
      true

  check "timeouts.read bounds a TLS record that trickles in, direct and proxied":
    # Every byte used to restart the sync backend's per-recv socket timeout.
    for proxy in ["", "PROXY"]:
      var cfg = cfgFor("PROXY")
      if proxy.len == 0: cfg.proxy = ""
      cfg.timeouts.read = 600
      let c = newNavi(cfg)
      let t0 = getMonoTime()
      var timedOut = false
      try: discard await c.get("https://127.0.0.1:" & port("TRICKLE_WIRE") & "/big")
      except TimeoutError: timedOut = true
      let ms = (getMonoTime() - t0).inMilliseconds
      await c.close()
      must timedOut and ms < 4000, proxy & " " & $timedOut & " after " & $ms & " ms"
    true

  check "a proxy that closes its session cleanly mid-body does not complete the body":
    let msg = failure(cfgFor("CUT"), origin & "/until-close")
    must "close_notify" in msg, msg
    true

  check "a proxy that ends its session but not the TCP connection ends the body":
    # Nothing more will arrive, so a client that waits for the socket waits for good.
    var cfg = cfgFor("LINGER")
    cfg.timeouts.read = 5000
    let t0 = getMonoTime()
    let msg = failure(cfg, origin & "/until-close")
    must "close_notify" in msg and (getMonoTime() - t0).inMilliseconds < 4000, msg
    true

  check "an http target's body cut without the proxy's close_notify is rejected":
    with(cfgFor("PROXY"), api):
      must (await api.get("http://target.invalid/until-close")).body.len == 100_000
    # OpenSSL reports a bare FIN as a read error, a RST as a missing close_notify.
    let msg = failure(cfgFor("RUDE"), "http://target.invalid/until-close")
    must "close_notify" in msg or "TLS read failed" in msg, msg
    true

  if failures.len > 0:
    echo backend, ": ", failures.len, " of ", passed + failures.len, " checks FAILED"
    quit 1
  echo "== ", backend, ": all ", passed, " https proxy checks OK =="

when defined(useChronos) or defined(useAsync):
  proc main() {.async.} = runAll()
  waitFor main()
else:
  proc main() = runAll()
  main()
