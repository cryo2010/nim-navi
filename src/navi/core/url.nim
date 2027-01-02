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

proc isIpv6Address(s: string): bool =
  ## Whether `s` is an IPv6 address. Not std/net's parser, which navi/js cannot use. One
  ## with a zone (`fe80::1%en0`) is not: that has no form in a URL that others agree on
  ## (RFC 9844 withdrew the one of RFC 6874), and it means nothing to the server, which
  ## would get it in the Host header.
  let halves = s.split("::")
  if halves.len > 2: return false
  var groups = 0
  for h, half in halves:
    if half.len == 0 and halves.len == 2: continue
    let parts = half.split(':')
    for i, part in parts:
      if '.' in part and h == halves.high and i == parts.high:      # `::ffff:1.2.3.4`
        let v4 = part.split('.')
        if v4.len != 4: return false
        for n in v4:
          # (A leading zero means octal to some: RFC 3986 has none.)
          if n.len notin 1 .. 3 or not n.allCharsInSet(Digits) or parseInt(n) > 255 or
             (n.len > 1 and n[0] == '0'):
            return false
        groups += 2
      elif part.len in 1 .. 4 and part.allCharsInSet(HexDigits): inc groups
      else: return false
  if halves.len == 2: groups <= 7 else: groups == 8

proc requireUserInfo(text, host: string) =
  ## `http://evil.test\@good.test/`: `fetch` would go to evil.test, and it drops a CR or LF
  ## wherever it is.
  for c in text:
    if c in {'\\', '\r', '\n', '\0'}:
      raise newException(UrlError, "navi: " & escape($c, "'", "'") &
        " in the user name or password of the URL for " & host.escape)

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
  let host = if result.isIpv6: "[" & result.hostname & "]" else: result.hostname
  let read = if result.port.len > 0: host & ":" & result.port else: host
  if hostPort != read and (result.port.len > 0 or hostPort != read & ":") or
      result.isIpv6 and not result.hostname.isIpv6Address:
    raise newException(UrlError, "navi: malformed URL host or port '" & hostPort & "'" &
      (if result.isIpv6 and '%' in result.hostname: " (an IPv6 zone is not supported)"
       else: ""))
  let userInfo = authority[0 ..< authority.len - hostPort.len]
  if userInfo.contains({'[', ']'}):
    raise newException(UrlError, "navi: '[' or ']' in the user name or password of the " &
      "URL for " & hostPort & "; write %5B or %5D")
  requireUserInfo(userInfo, hostPort)      # `parseUri` drops what is before another '@'
  if result.port.len > 0: discard portOf(result.port)

proc parseUrl*(s: string): Url =
  ## Raises `UrlError` for a malformed host or port.
  Url(raw: parseChecked(s))

const notInTarget = {'\x01' .. ' ', '\x7F' .. '\xFF'} - {'\r', '\n'}
  ## What a request target cannot carry (RFC 9112 3.2) and is sent as `%XX`. As curl does,
  ## `"`, `<` and `>` are left alone, and so are the bytes that would end the request line:
  ## `validateRequest` refuses CR, LF and NUL.

proc encoded(part: string): string =
  ## A path or query in the form that is sent. Existing escapes stay as they are, so a
  ## second pass changes nothing.
  if not part.contains(notInTarget): return part
  for c in part:
    if c in notInTarget: result.add '%' & toHex(c.ord, 2)
    else: result.add c

proc `$`*(u: Url): string =
  var raw = u.raw
  raw.path = encoded(raw.path)
  raw.query = encoded(raw.query)
  result = $raw
  # `std/uri` leaves these out, and the host would then read as the start of a path.
  if raw.scheme.len == 0 and raw.hostname.len > 0: result.insert("//", 0)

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

const notInHost = {'\0' .. ' ', '\x7F', '"', '#', '%', '/', ':', '<', '>', '?', '@', '[', '\\',
                   ']', '^', '`', '{', '|', '}'}
  ## Neither RFC 3986 nor a browser has these in a host, except in an IPv6 address. Some can
  ## only come from a middleware that sets the host. Other programs read such a URL
  ## differently: `evil.test\.good.test` is one host here, to which cookies of good.test
  ## would go, but `evil.test` to a browser and to some proxies. Bytes over 0x7F pass, and
  ## the resolver gets a UTF-8 name as it is.

proc requireHost(u: Url) =
  let h = u.host
  let bare = if h.len > 2 and h[0] == '[' and h[^1] == ']': h[1 .. ^2] else: h
  if h.contains(notInHost) and not bare.isIpv6Address:
    raise newException(UrlError, "navi: invalid character in URL host " & u.host.escape)
  requireUserInfo(u.raw.username & u.raw.password, h)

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
  ## A host that is not one is refused as well, with or without a scheme.
  ##
  ## Applied to the caller's target by `buildRequest`, and to every dispatch by
  ## `validateRequest`: a redirect leads to another URL, and a middleware can change it.
  ## `relativeOk` lets a target without a scheme pass: a middleware may answer such a
  ## request, or complete its URL, before it is sent.
  u.requireHost()
  let scheme = u.raw.scheme.toLowerAscii
  if scheme.len == 0:
    if relativeOk: return
    raise newException(UrlError, "navi: URL has no scheme: '" & $u & "'")
  if scheme notin ["http", "https"]:
    raise newException(UrlError, "navi: unsupported URL scheme '" & scheme & "' in '" &
      $u & "'" & (if scheme in ["ws", "wss"]: " (use `websocket`)" else: ""))
  if u.host.len == 0:
    raise newException(UrlError, "navi: URL has no host: '" & $u & "'")

proc parseWsUrl*(url: string, relativeOk = false): Url =
  ## Parse a WebSocket target into the URL its transport dials: `ws://` becomes
  ## `http://` and `wss://` becomes `https://`, so one scheme pair drives the pool
  ## key, `isTls`, the default port and the TLS identity. `http` and `https` stay as
  ## they are, and anything else raises `UrlError`, as does a URL without a host.
  ## `relativeOk` lets a target without a scheme pass, as `requireHttp` does.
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
  result.requireHttp(relativeOk)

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
  ## The path in the form that is sent.
  if u.raw.path.len == 0: "/" else: encoded(u.raw.path)

proc requestTarget*(u: Url): string =
  ## The origin-form target sent on the request line: path plus query. It always starts
  ## with a slash, since `absoluteTarget` puts it right after the host.
  result = u.path
  if not result.startsWith('/'): result.insert("/", 0)
  if u.raw.query.len > 0:
    result.add('?')
    result.add(encoded(u.raw.query))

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
