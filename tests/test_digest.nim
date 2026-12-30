## Digest auth: the pure computation (RFC 2617 test vector) and the end-to-end
## 401-challenge/retry flow against an in-process server.

import unittest
import std/[strutils, options]
import navi/core/[digest, headers, request, response, url]

suite "digest computation":
  test "the digest computation should match the worked example (RFC 2617 3.5)":
    let ch = parseChallenge(
      "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", " &
      "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", " &
      "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")
    check ch.isSome
    let header = digestAuthHeader("Mufasa", "Circle Of Life", "GET",
      "/dir/index.html", ch.get, cnonce = "0a4f113b")
    # The canonical response hash from the RFC example.
    check "response=\"6629fae49393a05397450978507c4ef1\"" in header
    check "qop=auth" in header
    check "nc=00000001" in header
    check "cnonce=\"0a4f113b\"" in header
    check "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"" in header

  test "the digest computation should match the SHA-256 worked example (RFC 7616 3.9.1)":
    let ch = parseChallenge(
      "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", " &
      "algorithm=SHA-256, " &
      "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", " &
      "opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"")
    check ch.isSome
    let header = digestAuthHeader("Mufasa", "Circle of Life", "GET",
      "/dir/index.html", ch.get,
      cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ")
    # The canonical SHA-256 response hash from the RFC example.
    check ("response=\"753927fa0e85d155564e2e272a28d1802ca10da" &
           "f4496794697cf8db5856cb6c1\"") in header
    check "algorithm=SHA-256" in header
    check "qop=auth" in header

  test "digestAuthHeader should yield no header when the algorithm is unsupported":
    # SHA-512-256 is not implemented; answering with an MD5 digest while echoing
    # algorithm=SHA-512-256 would be a header the server rejects, so refuse it.
    let ch = parseChallenge(
      "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256, qop=\"auth\"")
    check ch.isSome
    check digestAuthHeader("u", "p", "GET", "/", ch.get) == ""

  test "bestChallenge should prefer SHA-256 when both MD5 and SHA-256 are offered":
    let md5 = "Digest realm=\"r\", nonce=\"n-md5\", algorithm=MD5, qop=\"auth\""
    let sha = "Digest realm=\"r\", nonce=\"n-sha\", algorithm=SHA-256, qop=\"auth\""
    for order in [@[md5, sha], @[sha, md5]]:   # independent of header order
      let ch = bestChallenge(order)
      check ch.isSome
      check ch.get.algorithm == "SHA-256"
      check ch.get.nonce == "n-sha"

  test "bestChallenge should fall back to MD5 when it is the only supported offer":
    let ch = bestChallenge(@[
      "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256",  # unsupported
      "Digest realm=\"r\", nonce=\"n\", algorithm=MD5"])
    check ch.isSome
    check ch.get.algorithm == "MD5"

  test "bestChallenge should return none when no offer is answerable":
    check bestChallenge(@["Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256",
                          "Basic realm=\"r\""]).isNone

  test "parseChallenge should ignore a non-Digest scheme":
    check parseChallenge("Basic realm=\"x\"").isNone

  test "digestAuthHeader should escape a username that contains a quote or backslash":
    # A username with a double-quote must not terminate the quoted-string (header
    # injection); RFC 7616 quoted-pair backslash-escaping is used. The response
    # hash is still computed over the raw credentials.
    let ch = parseChallenge("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")
    let header = digestAuthHeader("ev\"il\\name", "p", "GET", "/", ch.get,
      cnonce = "abc")
    check "username=\"ev\\\"il\\\\name\"" in header
    # The realm boundary after the escaped username stays intact.
    check ", realm=\"r\"" in header

  test "digestAuthHeader should escape a quote in the request target":
    let ch = parseChallenge("Digest realm=\"r\", nonce=\"n\"")
    check "uri=\"/a\\\"b\"" in digestAuthHeader("u", "p", "GET", "/a\"b", ch.get)

  test "digestAuthHeader should omit qop, nc, and cnonce when the challenge has no qop":
    let ch = parseChallenge("Digest realm=\"r\", nonce=\"n\"")
    let header = digestAuthHeader("u", "p", "GET", "/", ch.get)
    check "qop" notin header
    check "cnonce" notin header
    check "nc=" notin header

  test "digestAuthHeader should send the cnonce of a session algorithm without qop (#541)":
    # The server needs it for HA1. RFC 2617 3.2.2.2.
    let ch = parseChallenge("Digest realm=\"r\", nonce=\"n\", algorithm=MD5-sess")
    let header = digestAuthHeader("u", "p", "GET", "/", ch.get, cnonce = "abc")
    check "cnonce=\"abc\"" in header
    check "response=\"e0241b9c750475ed04fc00719f65de23\"" in header
    check "qop" notin header
    check "nc=" notin header

  test "a challenge may escape characters and put spaces around the equals sign (#541)":
    let ch = parseChallenge(
      "Digest realm = \"a\\\"b, c\\\\\" , nonce\t=\"n\\\"1\",opaque=\"o\\\"\", algorithm = MD5")
    check ch.isSome
    check ch.get == DigestChallenge(realm: "a\"b, c\\", nonce: "n\"1", opaque: "o\"",
                                    algorithm: "MD5")
    # The hash is made of the plain values, and the header escapes them again.
    let header = digestAuthHeader("u", "p", "GET", "/", ch.get)
    check "realm=\"a\\\"b, c\\\\\"" in header
    check "nonce=\"n\\\"1\"" in header
    check "opaque=\"o\\\"\"" in header
    check "response=\"a6718364db7dc7165c87c6cb43adba49\"" in header

  test "a Digest challenge should be found among others on one line (#541)":
    let digest = "Digest realm=\"r\", nonce=\"n\", algorithm=MD5"
    for line in ["Basic realm=\"x\", " & digest, digest & ", Basic realm=\"x\"",
                 "Negotiate, " & digest, "Negotiate YWJj==, " & digest,
                 "Basic realm=\"Digest realm=\\\"q\\\", nonce=\\\"q\\\"\", " & digest,
                 "Digest realm=\"no nonce\", " & digest]:
      checkpoint line
      let ch = bestChallenge([line])
      check ch.isSome
      check ch.get(DigestChallenge()).realm == "r"
      check ch.get(DigestChallenge()).nonce == "n"
    check bestChallenge([digest & ", Digest realm=\"r\", nonce=\"s\", algorithm=SHA-256"])
      .get.nonce == "s"
    # Parameters of another scheme do not belong to it.
    check parseChallenge("Digest realm=\"r\", Other nonce=\"n\"").isNone

  test "a broken challenge should be ignored or read as far as it goes":
    for line in ["", "Digest", "Digest ", "Digest =", "Digest realm", "Digest realm=",
                 "Digest realm=\"", "Digest realm=\"r\\", ",,=,=\"", "Digest nonce=\"n\""]:
      check parseChallenge(line).isNone
    check parseChallenge("digest realm=r, nonce=\"n").get.nonce == "n"

# End-to-end flow uses a plain-http in-process server (no TLS needed).
import std/[net, os]
import navi

proc serveDigest(portOut: ptr int) {.thread.} =
    ## Answer the first request with a 401 Digest challenge, then check the
    ## Authorization header on the retry and return 200 when it is present.
    var server = newSocket()
    server.setSockOpt(OptReuseAddr, true)
    server.bindAddr(Port(0), "127.0.0.1")
    server.listen()
    portOut[] = server.getLocalAddr()[1].int

    proc readReq(c: Socket): string =
      while "\r\n\r\n" notin result:
        let b = c.recv(1)
        if b.len == 0: break               # the client hung up
        result.add b

    block firstRequest:
      var c: Socket
      server.accept(c)
      discard readReq(c)
      let body = "unauthorized"
      c.send("HTTP/1.1 401 Unauthorized\r\n" &
             "WWW-Authenticate: Digest realm=\"navi\", qop=\"auth\", " &
             "nonce=\"abc123\", opaque=\"xyz\"\r\n" &
             "Content-Length: " & $body.len & "\r\nConnection: close\r\n\r\n" & body)
      c.close()

    block retry:
      var c: Socket
      server.accept(c)
      let req = readReq(c).toLowerAscii
      let ok = "authorization: digest" in req and "response=" in req and
               "uri=\"/secret\"" in req
      let body = if ok: "welcome" else: "still unauthorized"
      let status = if ok: "200 OK" else: "401 Unauthorized"
      c.send("HTTP/1.1 " & status & "\r\nContent-Length: " & $body.len &
             "\r\nConnection: close\r\n\r\n" & body)
      c.close()
    server.close()

proc serveDigestMulti(portOut: ptr int) {.thread.} =
  ## Offer both an MD5 and a SHA-256 challenge; the client must answer the
  ## stronger one, so the retry is accepted only when it declares SHA-256.
  var server = newSocket()
  server.setSockOpt(OptReuseAddr, true)
  server.bindAddr(Port(0), "127.0.0.1")
  server.listen()
  portOut[] = server.getLocalAddr()[1].int

  proc readReq(c: Socket): string =
    while "\r\n\r\n" notin result:
      let b = c.recv(1)
      if b.len == 0: break               # the client hung up
      result.add b

  block firstRequest:
    var c: Socket
    server.accept(c)
    discard readReq(c)
    let body = "unauthorized"
    c.send("HTTP/1.1 401 Unauthorized\r\n" &
           "WWW-Authenticate: Digest realm=\"navi\", qop=\"auth\", " &
           "nonce=\"md5nonce\", algorithm=MD5\r\n" &
           "WWW-Authenticate: Digest realm=\"navi\", qop=\"auth\", " &
           "nonce=\"shanonce\", algorithm=SHA-256\r\n" &
           "Content-Length: " & $body.len & "\r\nConnection: close\r\n\r\n" & body)
    c.close()

  block retry:
    var c: Socket
    server.accept(c)
    let req = readReq(c)
    let ok = "algorithm=SHA-256" in req and "nonce=\"shanonce\"" in req
    let body = if ok: "welcome" else: "wrong algorithm"
    let status = if ok: "200 OK" else: "401 Unauthorized"
    c.send("HTTP/1.1 " & status & "\r\nContent-Length: " & $body.len &
           "\r\nConnection: close\r\n\r\n" & body)
    c.close()
  server.close()

suite "the answer to a response":
  test "a challenge is answered for the target of the request, once":
    let auth = digestAuth("user", "pass")
    var req = Request(verb: GET, url: parseUrl("http://a.test/x?y=1"), headers: initHeaders())
    let resp = initResponse(401, "", "", initHeaders({"www-authenticate":
      "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256"}), "")
    check "uri=\"/x?y=1\"" in digestAnswer(auth, req, resp)
    check digestAnswer(basicAuth("user", "pass"), req, resp) == ""
    var other = resp
    other.status = 403
    check digestAnswer(auth, req, other) == ""
    other = resp
    other.headers["www-authenticate"] = "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512"
    check digestAnswer(auth, req, other) == ""
    req.headers["authorization"] = "Bearer x"       # the caller's, or the first answer
    check digestAnswer(auth, req, resp) == ""

suite "digest auth end to end":
  test "the client should answer a 401 Digest challenge and retry with credentials":
    var port = 0
    var th: Thread[ptr int]
    createThread(th, serveDigest, addr port)
    while port == 0: sleep(5)

    var cfg = initNaviConfig()
    cfg.auth = digestAuth("user", "pass")
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:" & $port & "/secret")
    check res.status == 200
    check res.body == "welcome"
    joinThread(th)

  test "the client should answer the SHA-256 challenge when the server also offers MD5":
    var port = 0
    var th: Thread[ptr int]
    createThread(th, serveDigestMulti, addr port)
    while port == 0: sleep(5)

    var cfg = initNaviConfig()
    cfg.auth = digestAuth("user", "pass")
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:" & $port & "/secret")
    check res.status == 200
    check res.body == "welcome"
    joinThread(th)
