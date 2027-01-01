## Fuzz target: the cookie jar.
##
## The input is a script of responses that set cookies, and of requests. Each cookie has a
## value of its own, so that the target knows for every one that is sent who set it and how:
##
## - It goes to nobody but its server and that one's relatives.
## - One with `Secure` never goes out in the clear, and nothing that arrives in the clear
##   replaces or removes it.
## - `__Host-` and `__Secure-` hold what they promise.
## - The jar and the `Cookie` line stay within their limits.
import std/[options, sets, strutils, tables, times]
import navi/core/[cookies, headers, request, response, url]
include ./fuzzlib

const
  hosts = ["a.test", "b.a.test", "c.b.a.test", "evil.test", "ba.test", "test", "A.test",
           "10.0.0.1", "1.0.0.1", "[::1]", "a.co.uk", "b.co.uk"]
  paths = ["/", "/x", "/x/", "/x/y", "/xy", "/%20;a"]
  names = ["s", "t", "__Host-s", "__Secure-s", "__hOSt-s", "s "]

type Origin = object
  host: string
  tls: bool
  path: string

proc nextOrigin(cur: var Cursor): Origin =
  let b = cur.nextByte
  Origin(host: hosts[(b and 15) mod hosts.len], tls: (b and 16) != 0,
         path: paths[(b shr 5) mod paths.len])

proc url(o: Origin): Url =
  parseUrl((if o.tls: "https://" else: "http://") & o.host & o.path)

proc related(a, b: string): bool =
  ## Whether a cookie of host `a` may ever get to host `b`: both are the same, or end in
  ## the same two labels (there is no public suffix list, see cookies.nim).
  let (a, b) = (a.toLowerAscii, b.toLowerAscii)
  if a == b: return true
  if a[0] in Digits + {'['} or b[0] in Digits + {'['}: return false
  let (x, y) = (a.split('.'), b.split('.'))
  x.len >= 2 and y.len >= 2 and x[^2 .. ^1] == y[^2 .. ^1]

proc secured(jar: CookieJar): HashSet[string] =
  ## The `Secure` ones that do not end by themselves within this input.
  for c in jar.items:
    if c.secure and (c.expires.isNone or c.expires.get > getTime() + 1.minutes):
      result.incl c.value

fuzzMain:
  var cur = Cursor(data: input)
  let jar = newCookieJar()
  var setBy: Table[string, Origin]
  var serial, floods = 0
  var steps = 0
  while not cur.done and steps < 32:
    inc steps
    let op = cur.nextByte
    let origin = cur.nextOrigin
    if op mod 3 != 0:
      # A parser has refused these three in a field before it gets here.
      let attributes = cur.nextPart.multiReplace(("\r", ""), ("\n", ""), ("\0", ""))
      # (A flood is slow, so most inputs cannot have one.)
      let count = if op >= 0xF0 and floods < 1 and input[^1] == '\xFF': 185 else: 1
      if count > 1: inc floods
      var headers: Headers
      for i in 1 .. count:
        inc serial
        # Many cookies together do not fit in one line.
        let value = "v" & $serial & "x".repeat(if count > 1: 60 else: 0)
        setBy[value] = origin
        let name = names[(op shr 2) mod names.len] & (if count > 1: $i else: "")
        headers.add("Set-Cookie", name & "=" & value & ";" & attributes)
      if (op and 0x40) != 0: headers.add("set-cookie", attributes)       # as it is
      let before = jar.secured
      jar.storeCookies(origin.url, initResponse(200, "", "HTTP/1.1", headers, ""))
      if count == 1 and (op and 0x40) == 0:
        let all = attributes.toLowerAscii
        for part in all.split(';'):
          let p = part.strip
          if (p in ["max-age=0", "max-age=-1"] and all.count("max-age") == 1) or
             (p == "expires=wed, 09 jun 1999 10:18:14 gmt" and all.count("expires") == 1 and
              "max-age" notin all):
            for c in jar.items: doAssert c.value != "v" & $serial, "a cookie was not deleted"
      if not origin.tls:
        doAssert before <= jar.secured, "a Secure cookie was replaced in the clear"
      doAssert jar.len <= 3000
      var perDomain: CountTable[string]
      for c in jar.items:
        perDomain.inc c.domain
        doAssert c.name.len in 1 .. 4096 and c.path.startsWith('/')
        if c.secure and c.value in setBy: doAssert setBy[c.value].tls, "Secure in the clear"
      if perDomain.len > 0: doAssert perDomain.largest.val <= 180, "too many for a domain"
    else:
      var req = Request(verb: GET, url: origin.url)
      jar.applyCookies(req)
      let lines = req.headers.getAll("cookie")
      # What the host itself set for all paths does come back, unless the line is full.
      for c in jar.items:
        if c.value in setBy and c.path == "/" and (origin.tls or not c.secure) and
           cmpIgnoreCase(c.domain, parseUrl("http://" & origin.host).host) == 0 and
           c.expires.isNone and jar.len < 50:
          doAssert lines.len == 1 and c.value in lines[0], c.name & " was not sent"
      doAssert lines.len <= 1
      if lines.len == 0: continue
      let line = lines[0]
      doAssert line.len + "Cookie: ".len <= 8190, "the line is too long"
      doAssert not hasCtlChars(line)
      let secure = jar.secured
      for pair in line.split("; "):
        let eq = pair.find('=')
        if eq < 0 or pair.substr(eq + 1) notin setBy: continue           # a raw one
        let (name, value) = (pair.substr(0, eq - 1), pair.substr(eq + 1))
        let setter = setBy[value]
        for c in jar.items:
          if c.value != value: continue
          let (path, want) = (origin.url.path, c.path)
          doAssert path == want or (path.startsWith(want) and
            (want.endsWith('/') or path[want.len] == '/')), want & " sent to " & path
          if c.hostOnly: doAssert cmpIgnoreCase(setter.host, origin.host) == 0,
            "a cookie of " & setter.host & " alone sent to " & origin.host
          if name.toLowerAscii.startsWith("__host-"): doAssert c.path == "/", "__Host- " & c.path
        doAssert related(setter.host, origin.host), "cookie of " & setter.host & " sent to " &
          origin.host
        if value in secure: doAssert origin.tls, "a Secure cookie in the clear"
        let prefix = name.toLowerAscii
        if prefix.startsWith("__host-") or prefix.startsWith("__secure-"):
          doAssert origin.tls and setter.tls, name & " in the clear"
        if prefix.startsWith("__host-"):
          doAssert cmpIgnoreCase(setter.host, origin.host) == 0, name & " to another host"
  discard $jar
