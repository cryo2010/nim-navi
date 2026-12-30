## URL handling built on std/uri, plus prefix joining and a query builder.

import std/[uri, strutils, sequtils]

type
  Url* = object
    raw*: Uri

  UrlError* = object of ValueError
    ## navi does not send a request to this URL: the scheme is not one of the call's, there
    ## is no host, or the port is not a port. Also raised for the `Location` of a redirect.
    ## The same URL would fail again, so such a request is not retried.

proc badPort(port: string) {.noreturn.} =
  raise newException(UrlError, "navi: invalid URL port '" & port & "'")

proc parsePort*(s: string): int =
  ## 1 .. 65535, or 0 for anything else.
  if s.len notin 1 .. 5 or not s.allCharsInSet(Digits): return 0
  result = parseInt(s)
  if result > 65535: result = 0

proc portOf(s: string): int =
  ## A URL's port: 1 to 5 digits that make a number from 1 to 65535. `parseInt` also
  ## takes `+80` and `8_0`, which other programs read differently or not at all.
  result = parsePort(s)
  if result == 0: badPort(s)

proc parseChecked(s: string): Uri =
  ## `parseUri`, which never fails: it strings the pieces of `h:73:00` together to the port
  ## 7300, and drops brackets wherever they are. What it would read into a malformed
  ## authority is refused here, while the text can still be seen. An empty port is legal
  ## and means the default one (RFC 3986 3.2.3).
  result = parseUri(s)
  let start = if s.startsWith("//"): 2
              elif s.continuesWith("://", result.scheme.len): result.scheme.len + 3
              else: return
  let stop = s.find({'/', '?', '#'}, start)
  let authority = s[start ..< (if stop < 0: s.len else: stop)]
  let hostPort = authority[authority.rfind('@') + 1 .. ^1]
  let v6 = hostPort.startsWith("[")
  var colon = if v6: hostPort.find("]:") else: hostPort.find(':')
  if v6 and colon >= 0: inc colon
  let host = if colon < 0: hostPort else: hostPort[0 ..< colon]
  let bare = if v6 and host.endsWith("]"): host[1 .. ^2] else: host
  if bare.contains({'[', ']'}):
    raise newException(UrlError, "navi: malformed URL host '" & hostPort & "'")
  if colon >= 0 and colon < hostPort.high: discard portOf(hostPort[colon + 1 .. ^1])

proc parseUrl*(s: string): Url =
  ## Raises `UrlError` for a malformed host or port.
  Url(raw: parseChecked(s))

proc `$`*(u: Url): string = $u.raw

proc scheme*(u: Url): string = u.raw.scheme
proc host*(u: Url): string = u.raw.hostname
proc isTls*(u: Url): bool = cmpIgnoreCase(u.raw.scheme, "https") == 0

proc hostLiteral*(u: Url): string =
  ## The host as it must appear in a Host header or request authority. std/uri
  ## strips the brackets from an IPv6 literal (`[2001:db8::1]` -> `2001:db8::1`),
  ## but an address with colons is ambiguous unbracketed (RFC 3986 3.2.2), so
  ## re-wrap it. A regular hostname or IPv4 literal passes through unchanged.
  let h = u.host
  if ':' in h and not h.startsWith("["): "[" & h & "]" else: h

proc port*(u: Url): int =
  ## Explicit port, or the scheme default (443 for https, else 80). A malformed or
  ## out-of-range port (e.g. set by a middleware) raises `UrlError`.
  if u.raw.port.len > 0: return portOf(u.raw.port)
  if u.isTls: 443 else: 80

proc requireHttp*(u: Url, relativeOk = false) =
  ## Raise `UrlError` unless `u` is an `http` or `https` URL with a host. Everything that
  ## opens a connection reads "not https" as "cleartext", so a `wss:` or `ftp:` URL that
  ## came this far went out unencrypted, on port 80 (#507).
  ##
  ## A URL without a host, e.g. `https:///path`, is not dialable, yet it used to travel
  ## all the way to the transport: over a configured `unixSocket` (which never resolves
  ## the host) or, on a platform whose `getaddrinfo("")` resolves to loopback (macOS),
  ## over TCP to 127.0.0.1. With TLS that was the dangerous case, because an empty host
  ## meant no SNI and no certificate identity check, so any chain-valid certificate was
  ## accepted (#435).
  ##
  ## Applied to the caller's target by `buildRequest`, to a redirect's by
  ## `redirectRequest`, and to every dispatch by `validateRequest`, since a middleware can
  ## change the URL in between. `relativeOk` lets a target without a scheme
  ## pass: a middleware may answer such a request, or complete its URL, before it is sent.
  let scheme = u.raw.scheme.toLowerAscii
  if scheme.len == 0:
    if relativeOk: return
    raise newException(UrlError, "navi: URL has no scheme: '" & $u & "'")
  if scheme notin ["http", "https"]:
    raise newException(UrlError, "navi: unsupported URL scheme '" & scheme & "' in '" &
      $u & "'" & (if scheme in ["ws", "wss"]: " (use `websocket`)" else: ""))
  if u.host.len == 0:
    raise newException(UrlError, "navi: URL has no host: '" & $u & "'")

proc parseWsUrl*(url: string): Url =
  ## Parse a WebSocket target into the URL its transport dials: `ws://` becomes
  ## `http://` and `wss://` becomes `https://`, so one scheme pair drives the pool
  ## key, `isTls`, the default port and the TLS identity. `http` and `https` stay as
  ## they are, and anything else raises `UrlError`, as does a URL without a host.
  ##
  ## The scheme is case-insensitive (RFC 3986 3.1), so the prefix is matched on a
  ## lowercased copy. Matching it case-sensitively was a silent TLS downgrade:
  ## `WSS://host/chat` kept its scheme, `isTls` (which compares against `https`)
  ## then read false and the default port became 80, so a caller that asked for a
  ## secure WebSocket got a cleartext one.
  let lowered = url.toLowerAscii
  var s = url
  if lowered.startsWith("ws://"): s = "http://" & s["ws://".len .. ^1]
  elif lowered.startsWith("wss://"): s = "https://" & s["wss://".len .. ^1]
  result = parseUrl(s)
  result.requireHttp()

proc originKey*(scheme, host: string, port: int): string =
  ## Canonical origin key `scheme://host:port`. Scheme and host are lowercased
  ## (both are case-insensitive per RFC 3986 3.2.2), so differently-cased URLs for
  ## the same origin share one connection pool and one Alt-Svc cache entry. Single
  ## source of truth for pool keys and the Alt-Svc cache.
  scheme.toLowerAscii & "://" & host.toLowerAscii & ":" & $port

proc originKey*(u: Url): string =
  ## Pool key identifying a reusable connection: scheme, host, and port.
  originKey((if u.isTls: "https" else: "http"), u.host, u.port)

proc path*(u: Url): string =
  if u.raw.path.len == 0: "/" else: u.raw.path

proc requestTarget*(u: Url): string =
  ## The origin-form target sent on the request line: path plus query. It always starts
  ## with a slash, since `absoluteTarget` puts it right after the host.
  result = u.raw.path
  if not result.startsWith('/'): result.insert("/", 0)
  if u.raw.query.len > 0:
    result.add('?')
    result.add(u.raw.query)

proc authority*(u: Url): string =
  ## The request authority: the host, bracketed if it is an IPv6 literal, plus the port
  ## unless it is the scheme's default. What :authority and Host carry.
  result = u.hostLiteral
  let p = u.port
  if not ((u.isTls and p == 443) or (not u.isTls and p == 80)):
    result.add(":" & $p)

proc absoluteTarget*(u: Url): string =
  ## The absolute-form target sent to an HTTP proxy: scheme://host[:port]/path.
  let scheme = if u.isTls: "https" else: "http"
  scheme & "://" & u.authority & u.requestTarget

proc join*(prefix: string, target: string): Url =
  ## Resolve `target` against `prefix` (ky's prefixUrl semantics). An absolute
  ## `target` (has a scheme) wins outright; otherwise it is appended to the path of
  ## the prefix. A query of the prefix goes in front of the target's; its fragment, which
  ## is never sent, is dropped.
  if target.len == 0:
    return parseUrl(prefix)
  let t = parseUri(target)
  if t.scheme.len > 0 or prefix.len == 0:
    return parseUrl(target)
  let pathEnd = prefix.find({'?', '#'})
  var base = if pathEnd < 0: prefix else: prefix[0 ..< pathEnd]
  if not base.endsWith('/'): base.add('/')
  result = parseUrl(base & target.strip(leading = true, trailing = false, chars = {'/'}))
  if pathEnd >= 0:
    let query = parseUri(prefix).query
    if query.len > 0:
      result.raw.query = if result.raw.query.len == 0: query
                         else: query & "&" & result.raw.query

proc removeDotSegments(path: string): string =
  ## RFC 3986 5.2.4: `path` with its `.` and `..` segments worked in. `..` stops at the
  ## root, and an absolute path stays one.
  let absolute = path.startsWith('/')
  let segments = path.split('/')
  var kept: seq[string]
  for i in ord(absolute) .. segments.high:
    let segment = segments[i]
    if segment == ".." and kept.len > 0: discard kept.pop()
    if segment notin [".", ".."]: kept.add segment
    elif i == segments.high: kept.add ""      # "/a/b/.." is the directory "/a/"
  (if absolute: "/" else: "") & kept.join("/")

proc resolve*(base: Url, location: string): Url =
  ## Resolve a redirect target (absolute or relative) against `base`, per
  ## RFC 3986. An absolute `location` replaces the base outright.
  ##
  ## Not `uri.combine`: that one turns `/a/../../b` into `b`, without the slash. Sent to a
  ## proxy as `http://a.test` & `b`, it names another host (#531).
  let target = parseChecked(location)
  let sameScheme = target.scheme.len == 0 or
                   cmpIgnoreCase(target.scheme, base.raw.scheme) == 0
  if not sameScheme or target.hostname.len > 0:
    result.raw = target
    if target.scheme.len == 0: result.raw.scheme = base.raw.scheme
    result.raw.path = removeDotSegments(target.path)
    return
  # No authority: that of the base, also for `https:///y` against https.
  result = base
  result.raw.anchor = target.anchor
  if target.path.len == 0:
    if target.query.len > 0: result.raw.query = target.query
    return
  result.raw.query = target.query
  var path = target.path
  if not path.startsWith('/'):               # relative to the directory of the base
    path = base.raw.path[0 .. base.raw.path.rfind('/')] & path
    if not path.startsWith('/'): path.insert("/", 0)
  result.raw.path = removeDotSegments(path)

proc withQuery*(u: Url, params: openArray[(string, string)]): Url =
  ## Return a copy of `u` with `params` appended to the query string.
  result = u
  let extra = params.mapIt(encodeUrl(it[0]) & "=" & encodeUrl(it[1])).join("&")
  if extra.len == 0: return
  result.raw.query =
    if u.raw.query.len == 0: extra else: u.raw.query & "&" & extra
