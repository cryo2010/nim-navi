## Resolve which proxy (if any) a request should use.
##
## Precedence: an explicit `proxy` option, else the standard environment
## variables (HTTP_PROXY/HTTPS_PROXY and lowercase forms), with NO_PROXY
## exclusions honored either way.
##
## The env vars are read, the proxy URL is parsed, and NO_PROXY is split ONCE
## when the client is built (`buildResolvedProxy`, called from `newNavi`/`extend`),
## not on every request attempt. Per request only the cheap NO_PROXY host match
## against the prepared list remains. Because `proxy` is documented as bound when
## connections open (not live-reconfigurable), freezing this at construction is
## consistent with navi's contract. An extended client with a different `proxy`
## string gets its own cache: `newNavi`/`extend` rebuild it after `mergeBase`.

import std/[os, strutils, base64, hashes]
from std/uri import decodeUrl
import ./url, ./request, ./headers, ./iplit
import ../backend/api

proc bad(source, why: string) {.noreturn.} =
  ## Refuse a proxy setting. `why` must never quote the URL: it may hold a password,
  ## and a malformed one can hold it anywhere (`http://user:pa/ss@host` parses to the
  ## host `user` with the port `pa`).
  raise newException(ValueError, "navi: " & source & ": " & why)

proc parsePort(source, s: string, default: int): int =
  if s.len == 0: return default
  for c in s:
    if c notin Digits: bad(source, "the proxy URL has an invalid port")
  result = if s.len > 5: 0 else: parseInt(s)
  if result < 1 or result > 65535:
    bad(source, "the proxy URL has a port out of range")

proc parseTarget(raw, source: string): ProxyTarget =
  ## Parse a proxy URL into a dial target. Empty `raw` -> a direct target.
  ##
  ## Raises `ValueError`, naming `source` (the option or environment variable), for
  ## anything that is not clearly a proxy navi supports, so a typo surfaces when the
  ## client is built instead of sending requests direct or in cleartext. `host:port`
  ## without a scheme means `http://`, as in curl.
  ##
  ## Not `parseUrl`: std/uri reads `proxy:8080` as the scheme `proxy` with no host
  ## (which used to mean "no proxy at all"), and splits the userinfo at the first `@`.
  if raw.len == 0: return direct()
  let s = raw.strip()
  if hasCtlChars(s): bad(source, "the proxy URL contains CR, LF, or NUL")
  let sep = s.find("://")
  let scheme = if sep >= 0: s[0 ..< sep].toLowerAscii else: "http"
  case scheme
  of "http", "https", "socks5", "socks5h", "socks": discard
  else:
    # Quoted only when it can be nothing but a scheme (see `bad`).
    let quoted = if scheme.len > 0 and scheme.allCharsInSet(Letters + Digits + {'+', '-', '.'}):
                   " '" & scheme & "'" else: ""
    bad(source, "unsupported proxy URL scheme" & quoted &
        " (use http, https, socks5 or socks5h)")
  let rest = if sep >= 0: s[sep + 3 .. ^1] else: s
  let stop = rest.find({'/', '?', '#'})
  let authority = if stop >= 0: rest[0 ..< stop] else: rest
  let tail = if stop >= 0: rest[stop .. ^1] else: ""
  if '@' in tail:
    bad(source, "the proxy URL has an '@' after its host; percent-encode '/', '?' and " &
        "'#' in the user name and password")
  if sep < 0 and tail.len > 0 and tail != "/":
    bad(source, "the proxy URL is not of the form scheme://host:port")

  # The last '@' ends the userinfo, so an unencoded one in the password still works.
  let at = authority.rfind('@')
  let userinfo = if at >= 0: authority[0 ..< at] else: ""
  let hostport = authority[at + 1 .. ^1]
  let colon = userinfo.find(':')
  let user = decodeUrl(if colon >= 0: userinfo[0 ..< colon] else: userinfo,
                       decodePlus = false)
  let pass = if colon >= 0: decodeUrl(userinfo[colon + 1 .. ^1], decodePlus = false)
             else: ""

  var host, port: string
  if hostport.startsWith("["):
    let close = hostport.find(']')
    if close < 0: bad(source, "the proxy URL has an unterminated IPv6 address")
    host = hostport[1 ..< close]
    port = hostport[close + 1 .. ^1]
    if port.len > 0:
      if port[0] != ':': bad(source, "the proxy URL has an invalid port")
      port = port[1 .. ^1]
  else:
    let c = hostport.rfind(':')
    host = if c >= 0: hostport[0 ..< c] else: hostport
    port = if c >= 0: hostport[c + 1 .. ^1] else: ""
    if ':' in host: bad(source, "an IPv6 proxy address needs brackets")
  if host.len == 0: bad(source, "the proxy URL has no host")
  if host.find(Whitespace) >= 0: bad(source, "the proxy URL has a space in its host")

  let socks = scheme.startsWith("socks")
  if not socks and ':' in user:
    # RFC 7617 2: the proxy would read "a:b" + "c" as the user "a".
    bad(source, "the proxy user name must not contain a colon")
  when not defined(ssl):
    if scheme == "https":
      bad(source, "an https:// proxy requires compiling with -d:ssl")
  result = ProxyTarget(
    kind: if socks: pkSocks5 else: pkHttp, tls: scheme == "https", host: host,
    port: parsePort(source, port,
                    if socks: 1080 elif scheme == "https": 443 else: 80),
    user: user, pass: pass)
  result.id = (if socks: "socks5" else: scheme) & "://" & host.toLowerAscii & ":" &
              $result.port & "#" & toHex(hash((user, pass)))

proc parseNoProxyPort(s: string): int =
  ## 1..65535, or 0 for anything else.
  if s.len notin 1 .. 5: return 0
  for c in s:
    if c notin Digits: return 0
  result = parseInt(s)
  if result > 65535: result = 0

proc parseNoProxyEntry(raw: string): NoProxyEntry =
  ## One NO_PROXY entry, in the forms curl and Go agree on: `*`; a name, which stands
  ## for its subdomains too, with or without a leading dot; an address, IPv6 with or
  ## without brackets; `address/bits`; and a name or address with `:port` (an IPv6
  ## address then needs its brackets). `nkNone` for anything else.
  let s = raw.toLowerAscii
  if s == "*": return NoProxyEntry(kind: nkAll)
  var ip: IpLiteral
  let slash = s.find('/')
  if slash >= 0:
    let bits = s[slash + 1 .. ^1]
    if bits.len notin 1 .. 3 or not bits.allCharsInSet(Digits) or
       not parseIpLiteral(s[0 ..< slash], ip): return
    let n = parseInt(bits)
    if n > (if ip.v6: 128 else: 32): return
    return NoProxyEntry(kind: nkNet, ip: ip.bytes, bits: if ip.v6: n else: n + 96)
  if parseIpLiteral(s, ip): return NoProxyEntry(kind: nkNet, ip: ip.bytes, bits: 128)
  var host = s
  var port = 0
  let colon = s.rfind(':')
  if colon >= 0:
    host = s[0 ..< colon]
    port = parseNoProxyPort(s[colon + 1 .. ^1])
    if port == 0: return
    if parseIpLiteral(host, ip):
      if ip.v6 and host[0] != '[': return     # `fe80::1%en0:80`, `1::2:99999`
      return NoProxyEntry(kind: nkNet, ip: ip.bytes, bits: 128, port: port)
  host = host.strip(chars = {'.'})
  if host.len == 0 or host.contains({'[', ']', ':', '*'}): return
  NoProxyEntry(kind: nkName, name: host, port: port)

proc prepareNoProxy(): seq[NoProxyEntry] =
  ## The NO_PROXY entries, separated by commas or blanks, parsed once. One that cannot
  ## be understood is left out, so its target goes through the proxy: other programs
  ## read the variable too, and may know forms that navi does not.
  let noProxy = getEnv("no_proxy", getEnv("NO_PROXY"))
  for raw in noProxy.split({',', ' ', '\t'}):
    let entry = parseNoProxyEntry(raw)
    if entry.kind != nkNone: result.add entry

proc inNet(ip: IpLiteral, entry: NoProxyEntry): bool =
  if not ip.v6 and entry.bits < 96: return false    # `::/0` is not about IPv4
  for i in 0 ..< entry.bits div 8:
    if ip.bytes[i] != entry.ip[i]: return false
  let rest = entry.bits mod 8
  rest == 0 or (ip.bytes[entry.bits div 8] xor entry.ip[entry.bits div 8]) shr (8 - rest) == 0

proc excludedBy(entries: seq[NoProxyEntry], url: Url): bool =
  ## True when the target of `url` matches a prepared NO_PROXY entry. A name is not
  ## looked up, so it never matches an address, nor an address a name.
  if entries.len == 0: return false
  var ip: IpLiteral
  let isIp = parseIpLiteral(url.host, ip)
  let host = url.host.toLowerAscii.strip(leading = false, chars = {'.'})
  for entry in entries:
    let matches = case entry.kind
      of nkNone: false
      of nkAll: true
      of nkName: not isIp and (host == entry.name or host.endsWith("." & entry.name))
      of nkNet: isIp and ip.inNet(entry)
    if matches and (entry.port == 0 or entry.port == url.port): return true

proc envTarget(names: varargs[string]): ProxyTarget =
  ## The proxy named by the first of `names` that is set. Set but empty means "no
  ## proxy", which is how one is switched off for a single command.
  for name in names:
    if not existsEnv(name): continue
    # A CGI server turns a request's `Proxy:` header into HTTP_PROXY, so there the
    # variable is the remote client's to choose ("httpoxy", CVE-2016-5385). Windows
    # variables are case-insensitive, so the lowercase name reads the same one.
    if existsEnv("REQUEST_METHOD") and
       (name == "HTTP_PROXY" or (defined(windows) and name == "http_proxy")):
      continue
    return parseTarget(getEnv(name).strip(), "environment variable " & name)
  direct()

proc buildResolvedProxy*(opts: NaviConfigBase): ResolvedProxy =
  ## Resolve the proxy configuration once, at client construction. Reads the env
  ## vars, parses the effective proxy URL, and prepares the NO_PROXY list up front
  ## so that per-request resolution is a cheap host match. A configured
  ## `unixSocket` takes precedence and bypasses proxies entirely (it is a local
  ## dial target, not a proxy). When `opts.proxy` is set it wins over the env for
  ## both http and https targets; otherwise the http/https env vars are parsed
  ## separately since the request scheme selects which applies.
  new(result)
  if opts.unixSocket.len > 0:
    result.unix = ProxyTarget(kind: pkUnix, host: opts.unixSocket)
    return
  result.noProxy = prepareNoProxy()
  if opts.proxy.len > 0:
    let t = parseTarget(opts.proxy, "config.proxy")
    result.httpTarget = t
    result.httpsTarget = t
  else:
    result.httpTarget = envTarget("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")
    result.httpsTarget = envTarget("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")

proc resolveFor(r: ResolvedProxy, url: Url): ProxyTarget =
  ## Resolve against an already-built cache: a cheap per-target NO_PROXY match.
  if r.unix.kind == pkUnix:
    return r.unix
  if excludedBy(r.noProxy, url):
    return direct()
  if url.isTls: r.httpsTarget else: r.httpTarget

proc resolveProxy*(opts: NaviConfigBase, url: Url): ProxyTarget =
  ## The proxy to dial for `url`, or a direct target when none applies, using the
  ## cache built at construction (`buildResolvedProxy`). Only the NO_PROXY host
  ## match is done per call; env reads and URL parsing already happened once.
  let r = opts.resolvedProxy
  if r == nil:
    # Defensive: a config that skipped `newNavi`/`extend` (e.g. constructed by
    # hand in a test) still resolves correctly, just without the cache.
    return buildResolvedProxy(opts).resolveFor(url)
  r.resolveFor(url)

proc connKey*(url: Url, proxy: ProxyTarget): string =
  ## The key a connection for `url` is pooled under: the origin, plus the proxy it is
  ## dialled through, so a connection is only ever reused on the same route.
  result = originKey(url)
  if proxy.isSet and proxy.kind != pkUnix: result.add(" via " & proxy.id)

proc connKey*(opts: NaviConfigBase, url: Url): string =
  connKey(url, resolveProxy(opts, url))

proc applyProxy*(rq: var Request, proxy: ProxyTarget) =
  ## Set how `rq` is written for the route it takes: absolute form plus the proxy's
  ## credentials when an HTTP proxy reads the request itself, origin form without them
  ## everywhere else. Called on the engine's own copy for every dispatch, so a redirect
  ## or a retry never inherits another route's credentials.
  rq.absoluteForm = usesAbsoluteForm(proxy, rq.url.isTls)
  rq.proxyAuth =
    if rq.absoluteForm and (proxy.user.len > 0 or proxy.pass.len > 0):
      hopSecret("Basic " & base64.encode(proxy.user & ":" & proxy.pass))
    else: HopSecret()

proc tunnelProxy*(opts: NaviConfigBase, url: Url): ProxyTarget =
  ## `resolveProxy` for a connection that must reach the target end to end whatever
  ## the scheme (a WebSocket): an HTTP proxy is asked for a tunnel for `ws://` too.
  result = resolveProxy(opts, url)
  result.alwaysTunnel = true

proc allowsH3*(opts: NaviConfigBase, url: Url): bool =
  ## Whether HTTP/3 may be used for `url`. QUIC is UDP straight to the origin, so with
  ## a proxy (or a Unix socket) configured for it, h3 would go around it and reveal the
  ## client to the target and the network.
  not resolveProxy(opts, url).isSet
