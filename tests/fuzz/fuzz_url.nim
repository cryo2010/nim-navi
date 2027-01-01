## Fuzz target: URLs, from the caller or from the `Location` of a server.
##
## The input is a base URL and a location. What navi lets through must be safe to put into a
## request, must mean the same when it is read again, and a redirect to another origin must
## not take credentials along.
import std/strutils
from std/uri import parseUri
import navi/core/[headers, request, redirect]
import navi/core/url
when not defined(js): import navi/core/iplit
include ./fuzzlib

const unsafeInTarget = {'\0' .. ' ', '\x7F' .. '\xFF'}

proc checkSendable(u: Url): bool =
  ## Whether navi would send a request to `u`. If so, everything it is made of is checked.
  try: u.requireHttp()
  except UrlError: return false
  doAssert cmpIgnoreCase(u.scheme, "https") == 0 or cmpIgnoreCase(u.scheme, "http") == 0
  doAssert u.host.len > 0, "no host"
  let port = try: u.port
             except UrlError: return false
  doAssert port in 1 .. 65535, "port " & $port
  let authority = u.authority
  doAssert not authority.contains({'\0' .. ' ', '\x7F', '/', '\\', '?', '#', '@', '%'}),
    "authority " & authority.escape
  let target = u.requestTarget
  doAssert target.startsWith('/'), "target " & target.escape
  if hasCtlChars(target): return false                   # refused by validateRequest
  doAssert not target.contains(unsafeInTarget), "target " & target.escape
  when not defined(js):
    if ':' in u.host:
      var ip: IpLiteral
      doAssert parseIpLiteral(u.host, ip) and ip.v6, "no IPv6 address: " & u.host.escape
  # What a proxy reads in the absolute form is what navi meant.
  let again = parseUrl(u.absoluteTarget)
  doAssert again.originKey == u.originKey, "a proxy reads " & again.originKey & " for " &
    u.originKey
  # A '#' gets into a target only through a middleware.
  doAssert again.requestTarget == target, "a proxy reads " & again.requestTarget.escape &
    " for " & target.escape
  let printed = parseUrl($u)
  doAssert printed.originKey == u.originKey and printed.requestTarget == target,
    "printed as " & $u
  true

proc dots(path: string): string =
  ## RFC 3986 5.2.4, word by word.
  var i = path
  while i.len > 0:
    if i.startsWith("/./"): i = i[2 .. ^1]
    elif i == "/.": i = "/"
    elif i.startsWith("/../") or i == "/..":
      i = if i.len == 3: "/" else: i[3 .. ^1]
      result.setLen(max(0, result.rfind('/')))
    else:
      let n = i.find('/', 1)
      result.add(if n < 0: i else: i[0 ..< n])
      i = if n < 0: "" else: i[n .. ^1]

proc strictTarget(base: Url, location: string): string =
  ## What RFC 3986 5.2.2 makes of a location without scheme and authority.
  let noFragment = location.split('#')[0]
  let q = noFragment.find('?')
  let path = if q < 0: noFragment else: noFragment[0 ..< q]
  var query = if q < 0: "" else: noFragment[q + 1 .. ^1]
  let basePath = if base.raw.path.len == 0: "/" else: base.raw.path
  if path.len == 0:
    result = basePath
    if query.len == 0: query = base.raw.query
  elif path[0] == '/': result = path.dots
  else: result = (basePath[0 .. basePath.rfind('/')] & path).dots
  if query.len > 0: result.add "?" & query

proc checkAuthority(text: string) =
  ## No other program may read another host in it: what the URL standard ends an authority
  ## at must not be in there, nor a second port.
  let start = text.find("://")
  if start < 0: return
  let authority = text[start + 3 .. ^1].split({'/', '?', '#'})[0]
  doAssert '\\' notin authority, "a browser reads another host in " & text.escape
  let host = authority[authority.rfind('@') + 1 .. ^1]
  doAssert host.startsWith('[') or host.count(':') <= 1, "two ports in " & text.escape

proc checkRedirect(base: Url, location: string) =
  let secrets = initHeaders({"Authorization": "a", "Cookie": "c", "Proxy-Authorization": "p",
                             "Host": "internal", "X-Other": "x"})
  for status in [301, 303, 307]:
    var req = Request(verb: POST, url: base, headers: secrets, body: "b")
    let next = try: redirectRequest(req, status, location)
               except UrlError: return
    let sendable = checkSendable(next.url)
    doAssert not next.headers.contains("cookie"), "the cookies went along"
    doAssert next.headers.contains("x-other")
    doAssert (next.verb == POST and next.body == "b") == (status == 307)
    if not sendable: return
    let same = next.url.originKey == base.originKey
    for name in ["authorization", "proxy-authorization"]:
      doAssert next.headers.contains(name) == same, name & " to " & next.url.originKey
    if not same and (cmpIgnoreCase(next.url.host, base.host) != 0 or
                     next.url.port != base.port):
      doAssert not next.headers.contains("host"), "the Host of another server"
    if ':' notin location and not location.startsWith("//") and base.raw.path.startsWith('/'):
      let want = Url(raw: base.raw)
      var strict = want
      let t = strictTarget(base, location)
      let cut = t.find('?')
      strict.raw.path = if cut < 0: t else: t[0 ..< cut]
      strict.raw.query = if cut < 0: "" else: t[cut + 1 .. ^1]
      doAssert next.url.requestTarget == strict.requestTarget, location.escape & " led to " &
        next.url.requestTarget & ", not " & strict.requestTarget
    # A location without an authority stays on the server.
    if location.startsWith("/") and not location.startsWith("//"):
      doAssert same, location.escape & " led to " & next.url.originKey
      for segment in next.url.raw.path.split('/'):
        doAssert segment notin [".", ".."], "dot segment in " & next.url.raw.path.escape

fuzzMain:
  var cur = Cursor(data: input)
  let first = cur.nextPart
  let second = cur.nextPart
  let base = try: parseUrl(first)
             except UrlError: Url()
  if checkSendable(base):
    checkAuthority(first)
    checkRedirect(base, second)
    try:
      let joined = join(first, second)
      if checkSendable(joined) and parseUri(second).scheme.len == 0:
        doAssert joined.originKey == base.originKey, "the prefix was " & base.originKey &
          ", and the request goes to " & joined.originKey
    except UrlError: discard
    let params = base.withQuery({first: second})
    doAssert checkSendable(params) and params.originKey == base.originKey
    doAssert params.raw.query.count('&') == base.raw.query.count('&') +
      ord(base.raw.query.len > 0), "a value has become a parameter"
  checkRedirect(parseUrl("https://user:pw@good.test/dir/file?q"), first)
  try:
    let u = parseWsUrl(first)
    discard checkSendable(u)
    doAssert u.isTls == (first.toLowerAscii.startsWith("wss:") or
                         first.toLowerAscii.startsWith("https:")), "TLS of " & first.escape
  except UrlError: discard
  doAssert shouldFollowRedirect(302, 0, 1, second) == (second.len > 0)
  doAssert not shouldFollowRedirect(302, 1, 1, second), "redirects without end"
  let answered = redirectRequest(Request(verb: GET, url: parseUrl("https://good.test/a"),
    headers: initHeaders({"Authorization": "Digest x"})), 302, "/b", digestAnswered = true)
  doAssert not answered.headers.contains("authorization")
