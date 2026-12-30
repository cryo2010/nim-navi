## A per-client cookie jar implementing the RFC 6265 subset a client needs.
##
## Stores cookies from Set-Cookie and replays matching ones. Honors Max-Age and
## Expires (Max-Age wins), host-only vs Domain matching, path matching with
## default-path derivation, and the Secure attribute; it rejects a Set-Cookie
## whose Domain the request host is not within, or that is a top-level domain or
## part of an IP address. There is no public suffix list. Replayed cookies are ordered per
## RFC 6265 5.4 (longer paths first). The jar is in-memory and
## per-client -- persistence across process restarts is a separate feature,
## intentionally not implemented here.

import std/[strutils, sequtils, algorithm, heapqueue, tables, times, options]
import ./headers, ./url, ./request, ./response, ./httpdate

type
  Cookie = object
    name, value, domain, path: string
    secure: bool
    hostOnly: bool           ## no Domain attribute: match the exact host only
    expires: Option[Time]    ## absolute expiry; none means a session cookie
    inClear: bool            ## set by an origin without TLS
    lastUse: int64           ## `CookieJar.uses` when it was last stored or sent
  SetCookieVerdict = enum
    ## What to do with a parsed Set-Cookie. `scStore` replaces/adds the cookie;
    ## `scDelete` evicts a matching stored cookie (Max-Age<=0 / past Expires);
    ## `scReject` leaves the store untouched (see `parseSetCookie`).
    scStore, scDelete, scReject
  CookieKey = tuple[name, domain, path: string]
    ## What makes two cookies the same one (RFC 6265 5.3.11).
  CookieJar* = ref object
    ## Holds at most `maxCookies`, and `maxCookiesPerDomain` for each domain; see
    ## `evict` for what goes when it is full.
    cookies: seq[Cookie]
    uses: int64              ## counts the requests and responses the jar took part in

  StoredCookie* = object
    ## A read-only snapshot of one stored cookie, for inspection/debugging (see
    ## `items`, `len`, `$`, and `Navi.cookies`). A value copy of the jar's internal
    ## state: mutating it does not touch the jar.
    name*, value*, domain*, path*: string
    secure*: bool
    hostOnly*: bool          ## no Domain attribute: matches the exact host only
    expires*: Option[Time]   ## absolute expiry; `none` means a session cookie

const
  # The server picks how many cookies it sets and how large they are, so each number
  # needs a bound (#532). RFC 6265 6.1 asks for at least 50 per domain, 3000 in total and
  # 4096 bytes each; busy sites need more than 50, so that one is Chromium's.
  maxCookies = 3000
  maxCookiesPerDomain = 180
  maxCookieBytes = 4096        ## name and value; a larger cookie is not stored
  maxCookiePathBytes = 1024    ## RFC 6265bis 5.6: a longer attribute is ignored
  maxCookieLineBytes = 8190
    ## The `Cookie` line of one request, name included. Apache and nginx take 8 KB for a
    ## line and answer a longer one with an error, which would lock the client out until
    ## the cookies expire.

proc newCookieJar*(): CookieJar = CookieJar()

func toStored(c: Cookie): StoredCookie =
  StoredCookie(name: c.name, value: c.value, domain: c.domain, path: c.path,
               secure: c.secure, hostOnly: c.hostOnly, expires: c.expires)

iterator items*(jar: CookieJar): StoredCookie =
  ## Yield a read-only snapshot of every cookie currently stored, in insertion
  ## order. Enumeration does NOT prune expired cookies: it reflects the stored
  ## state as-is, and `StoredCookie.expires` lets the caller detect staleness (a
  ## request via `applyCookies` still drops expired cookies before replaying).
  if jar != nil:
    for c in jar.cookies: yield toStored(c)

proc len*(jar: CookieJar): int = (if jar == nil: 0 else: jar.cookies.len)
  ## The number of cookies currently stored (including any expired-but-not-yet-
  ## pruned entries; see `items`).

proc `$`*(jar: CookieJar): string =
  ## A human-readable dump, one cookie per line, for quick debugging. Each line is
  ## `name=value; Domain=...; Path=...` plus `Secure` / `HostOnly` flags and the
  ## expiry (`Expires=...` or `session`). Not a wire format.
  if jar == nil: return
  for c in jar.cookies:
    if result.len > 0: result.add '\n'
    result.add c.name & "=" & c.value & "; Domain=" & c.domain & "; Path=" & c.path
    if c.secure: result.add "; Secure"
    if c.hostOnly: result.add "; HostOnly"
    if c.expires.isSome: result.add "; Expires=" & $c.expires.get
    else: result.add "; session"

const maxCookieAge = 315_360_000
  ## Ten years. The server picks `Max-Age`, and one near `high(int)` would overflow the
  ## clock arithmetic, which is a Defect.

proc parseMaxAge(s: string): Option[int] =
  ## RFC 6265 5.2.2: digits, or a minus sign and digits. The length does not matter, so
  ## that a far too small number still deletes the cookie; anything below 1 is 0.
  let digits = if s.startsWith("-"): s[1 .. ^1] else: s
  if digits.len == 0 or not digits.allCharsInSet(Digits): return
  if digits.len < s.len: return some(0)
  var age = 0
  for d in digits:
    if age > maxCookieAge div 10: return some(maxCookieAge)
    age = age * 10 + ord(d) - ord('0')
  some(min(age, maxCookieAge))

proc domainMatches(host, domain: string): bool =
  ## RFC 6265 5.1.3: host equals domain, or is a subdomain of it. Both in lower case.
  host.endsWith(domain) and
    (host.len == domain.len or host[^(domain.len + 1)] == '.')

proc isIpAddress(host: string): bool =
  ## Whether `host` is an IPv4 or IPv6 literal, which has no subdomains. As in the URL
  ## standard, a name whose last label is a number is an IPv4 address in some notation.
  ## (By hand, since `std/net` does not exist on js.)
  if ':' in host: return true
  let name = host.strip(leading = false, chars = {'.'})
  let last = name[name.rfind('.') + 1 .. ^1]
  last.len > 0 and (last.allCharsInSet(Digits) or
                    (last.startsWith("0x") and last[2 .. ^1].allCharsInSet(HexDigits)))

proc defaultPath(reqPath: string): string =
  ## RFC 6265 5.1.4: the request path up to (excluding) its last '/'. Of one too long to
  ## keep with each cookie, the nearest directory above that is not.
  if not reqPath.startsWith("/"): return "/"
  let i = reqPath.rfind('/', last = min(reqPath.high, maxCookiePathBytes))
  if i <= 0: "/" else: reqPath[0 ..< i]

proc pathMatches(reqPath, cookiePath: string): bool =
  ## RFC 6265 5.1.4 path-match (respects '/' boundaries).
  if reqPath == cookiePath: return true
  if reqPath.startsWith(cookiePath):
    return cookiePath.endsWith("/") or
           (reqPath.len > cookiePath.len and reqPath[cookiePath.len] == '/')
  false

proc prefixAllows(c: Cookie, secureContext: bool): bool =
  ## RFC 6265bis 5.5 cookie name prefixes (case-insensitive). `__Secure-` demands
  ## the Secure attribute over a secure origin; `__Host-` additionally demands a
  ## host-only cookie (no Domain) scoped to Path=/. A cookie that claims a prefix
  ## it doesn't satisfy is rejected rather than silently downgraded.
  let name = c.name.toLowerAscii
  if name.startsWith("__host-"):
    return secureContext and c.secure and c.hostOnly and c.path == "/"
  if name.startsWith("__secure-"):
    return secureContext and c.secure
  true

proc parseSetCookie(line, host, reqPath: string, secureContext: bool): (Cookie, SetCookieVerdict) =
  ## Parse one Set-Cookie. Returns (cookie, verdict): `scReject` when the cookie
  ## must be wholly ignored (its Domain attribute is not one the request host is
  ## within, a `__Host-`/`__Secure-` prefix violation, a Secure cookie from an origin
  ## without TLS, or one that is too large), `scDelete` when it is
  ## already expired (so a matching stored cookie is evicted), else `scStore`.
  let host = host.toLowerAscii
  var c = Cookie(hostOnly: true, domain: host, inClear: not secureContext,
                 path: defaultPath(reqPath))
  var maxAge = none(int)
  var expiresAt = none(Time)
  var i = 0
  for part in line.split(';'):
    let p = part.strip
    let (rawKey, rawVal, _) = splitParam(p)
    let (key, val) = (rawKey.strip, rawVal.strip)
    if i == 0:
      c.name = key
      c.value = val
    else:
      case key.toLowerAscii
      of "domain":
        let d = val.strip(chars = {'.'}).toLowerAscii
        if d.len > 0:
          # RFC 6265 5.3.5-6: a server may only scope a cookie to a domain the
          # request host is within; reject otherwise. An address is within nothing
          # but itself, and a single label (a top-level domain, "localhost") is no
          # scope to share either: both name the host alone or are rejected. There is
          # no public suffix list, so "co.uk" is taken for an ordinary domain.
          # Rejected, not deleted: the store must be left untouched.
          let alone = '.' notin d or isIpAddress(host)
          if (if alone: host != d else: not domainMatches(host, d)):
            return (c, scReject)
          c.domain = d
          c.hostOnly = alone
      of "path":
        if val.startsWith("/") and val.len <= maxCookiePathBytes: c.path = val
      of "secure": c.secure = true
      of "max-age":
        let seconds = parseMaxAge(val)
        if seconds.isSome: maxAge = seconds
      of "expires": expiresAt = parseHttpDate(val)
      else: discard
    inc i
  # Max-Age takes precedence over Expires when both are present.
  let now = getTime()
  var verdict = scStore
  if maxAge.isSome:
    if maxAge.get <= 0: verdict = scDelete
    else: c.expires = some(now + initDuration(seconds = maxAge.get))
  elif expiresAt.isSome:
    if expiresAt.get <= now: verdict = scDelete
    else: c.expires = expiresAt
  # A prefix violation is a rejection (ignore entirely), which takes precedence
  # over a delete: such a Set-Cookie must never touch the store.
  if not prefixAllows(c, secureContext): verdict = scReject
  # RFC 6265bis 5.7: nothing that came in the clear may claim to be Secure.
  if c.secure and not secureContext: verdict = scReject
  if c.name.len + c.value.len > maxCookieBytes: verdict = scReject
  (c, verdict)

proc live(c: Cookie, now: Time): bool =
  c.expires.isNone or c.expires.get > now

proc matchesHost(c: Cookie, host: string): bool =
  ## `host` in lower case.
  if c.hostOnly: host == c.domain
  else: domainMatches(host, c.domain)

func key(c: Cookie): CookieKey = (c.name, c.domain, c.path)

proc site(domain: string, labels: int): string =
  ## The last `labels` labels of `domain`; an address is a site of its own.
  if isIpAddress(domain): return domain
  var at = domain.len
  for _ in 1 .. labels:
    if at > 0: at = domain.rfind('.', last = at - 1)
    if at < 0: return domain
  domain[at + 1 .. ^1]

type
  Standing = tuple[order, fewer, next, group: int]
    ## Where a group of cookies stands among those that have to give one up; the lowest is
    ## the one to do so. `next` is the rank of the cookie that would go.
  Site = object
    size: int
    groups: HeapQueue[Standing]

proc evict(jar: CookieJar) =
  ## Bring the jar back within its limits: expired cookies go first, then for each domain
  ## that has too many those set without TLS (or else such an origin, which may not replace
  ## a Secure cookie, could push it out and set its own: RFC 6265bis 5.7), then the least
  ## recently used. If the jar is still too full, the site with the most cookies gives one
  ## up, again and again, so that no site can push out those of others.
  ##
  ## Without a public suffix list, a site is the last two labels. Some of those, like
  ## "co.uk", are shared by strangers, so in there it is the group of three labels with the
  ## most cookies that gives one up, after those set without TLS.
  if jar.cookies.len <= maxCookiesPerDomain: return
  var count: CountTable[string]
  proc isOver(): bool =
    count.clear()
    for c in jar.cookies: count.inc c.domain
    jar.cookies.len > maxCookies or count.largest.val > maxCookiesPerDomain
  if not isOver(): return
  let now = getTime()
  jar.cookies.keepItIf(it.live(now))
  if jar.cookies.len == 0 or not isOver(): return
  # The order in which cookies go; the sort is stable, so the older one of two is first.
  var order = toSeq(0 .. jar.cookies.high)
  order.sort(proc (a, b: int): int =
    result = cmp(jar.cookies[b].inClear, jar.cookies[a].inClear)
    if result == 0: result = cmp(jar.cookies[a].lastUse, jar.cookies[b].lastUse))
  var gone = newSeq[bool](jar.cookies.len)
  var left = jar.cookies.len
  template drop(i: int) =
    gone[i] = true
    dec left
  for i in order:
    if count[jar.cookies[i].domain] > maxCookiesPerDomain:
      count.inc(jar.cookies[i].domain, -1)
      drop i
  if left > maxCookies:
    var members: OrderedTable[string, seq[int]]     # by three labels: ranks, last to go first
    for rank in countdown(order.high, 0):
      if not gone[order[rank]]:
        members.mgetOrPut(jar.cookies[order[rank]].domain.site(3), @[]).add rank
    var groups = toSeq(members.values)
    proc standing(group: int): Standing =
      let next = groups[group][^1]
      (ord(not jar.cookies[order[next]].inClear), -groups[group].len, next, group)
    var sites: OrderedTable[string, Site]
    for group in 0 .. groups.high:
      let two = jar.cookies[order[groups[group][0]]].domain.site(2)
      sites.mgetOrPut(two, Site()).size += groups[group].len
      sites[two].groups.push standing(group)
    var bySize = toSeq(sites.values)
    var largest: HeapQueue[Standing]
    proc standing(s: Site, at: int): Standing = (0, -s.size, s.groups[0].next, at)
    for at in 0 .. bySize.high: largest.push bySize[at].standing(at)
    while left > maxCookies:
      let at = largest.pop().group
      let group = bySize[at].groups.pop().group
      drop order[groups[group].pop()]
      dec bySize[at].size
      if groups[group].len > 0: bySize[at].groups.push standing(group)
      if bySize[at].size > 0: largest.push bySize[at].standing(at)
  var at = 0
  jar.cookies.keepItIf((inc at; not gone[at - 1]))

proc sharedTail(domain, host: string): int =
  ## How long a domain of `host` may be for a cookie on it to meet one on `domain`, that
  ## is, for either to be within the other: the whole labels at the end of both, or any
  ## length if `host` is within `domain`.
  if domainMatches(host, domain): return high(int)
  var n = 0
  while n < domain.len and n < host.len and domain[^(n + 1)] == host[^(n + 1)]:
    inc n
    if n == host.len:
      if domain[^(n + 1)] == '.': result = n
    elif n < domain.len and domain[^(n + 1)] == '.' and host[^(n + 1)] == '.': result = n

proc dropShadowing(jar: CookieJar, host: string,
                   arrived: var seq[(Cookie, SetCookieVerdict)]) =
  ## Drop what an origin without TLS may not set: a cookie that would be sent where a
  ## stored Secure one is, by the same name (RFC 6265bis 5.7). Anyone on the network can
  ## speak for that origin, and the server cannot tell the two apart.
  ##
  ## One pass over both, sorted by name and path, so that the stored ones whose path is the
  ## beginning of the current one are on a stack: the origin picks all the names and paths.
  type Entry = tuple[name, path: string, at, reach: int]     # at -1: a stored one
  let now = getTime()
  var names: Table[string, bool]
  for (c, _) in arrived: names[c.name] = true
  var entries: seq[Entry]
  for c in jar.cookies:
    if c.secure and c.name in names and c.live(now):
      let reach = sharedTail(c.domain, host)
      if reach > 0: entries.add (c.name, c.path, -1, reach)
  if entries.len == 0: return
  for i, (c, _) in arrived: entries.add (c.name, c.path, i, c.domain.len)
  entries.sort()
  var barred = newSeq[bool](arrived.len)
  var above: seq[int]
  for i in 0 .. entries.high:
    while above.len > 0 and (entries[above[^1]].name != entries[i].name or
                             not entries[i].path.startsWith(entries[above[^1]].path)):
      discard above.pop()
    if entries[i].at < 0: above.add i
    else:
      for k in above:
        # `pathMatches`, knowing that it begins with it.
        let n = entries[k].path.len
        if entries[k].reach >= entries[i].reach and
           (n == entries[i].path.len or entries[k].path.endsWith("/") or
            entries[i].path[n] == '/'):
          barred[entries[i].at] = true
          break
  var at = 0
  arrived.keepItIf((inc at; not barred[at - 1]))

proc storeCookies*(jar: CookieJar, url: Url, resp: Response) =
  ## Keep the cookies `resp` sets. A nil jar keeps none. The work is about linear in the
  ## number of cookies, of the response and of the jar.
  if jar == nil: return
  var arrived: seq[(Cookie, SetCookieVerdict)]
  var latest: Table[CookieKey, int]      # the last one of the response counts
  for (name, value) in resp.headers.pairs:
    if cmpIgnoreCase(name, "set-cookie") != 0: continue
    let (c, verdict) = parseSetCookie(value, url.host, url.path, url.isTls)
    if c.name.len == 0: continue   # a nameless cookie is ignored
    if verdict == scReject: continue   # RFC 6265 5.3: ignore, leave the store as is
    latest[c.key] = arrived.len
    arrived.add (c, verdict)
  var at = 0
  arrived.keepItIf((inc at; latest[it[0].key] == at - 1))
  if not url.isTls and arrived.len > 0:
    jar.dropShadowing(url.host.toLowerAscii, arrived)
  if arrived.len == 0: return
  # Evict any matching stored cookie for both the store (replace) and delete
  # (expired) cases; a rejection above never reaches here.
  latest.clear()
  for i, (c, _) in arrived: latest[c.key] = i
  jar.cookies.keepItIf(it.key notin latest)
  inc jar.uses
  for (c, verdict) in arrived:
    if verdict == scStore:
      jar.cookies.add c
      jar.cookies[^1].lastUse = jar.uses
  jar.evict()

proc applyCookies*(jar: CookieJar, req: var Request) =
  ## Add the cookies stored for `req`. A nil jar has none.
  if jar == nil or req.headers.contains("cookie"): return # caller set cookies explicitly
  let now = getTime()
  jar.cookies.keepItIf(it.live(now))   # drop cookies whose expiry has passed
  let host = req.url.host.toLowerAscii
  var matched: seq[int]
  for i, c in jar.cookies:
    if c.matchesHost(host) and
       pathMatches(req.url.path, c.path) and
       (not c.secure or req.url.isTls):
      matched.add i
  if matched.len == 0: return
  # RFC 6265 5.4: longer paths (more specific) first; equal paths keep their
  # existing (creation) order. Nim's sort is stable, so the seq order already in
  # place is the creation-time tie-break the RFC calls for.
  matched.sort(proc (a, b: int): int = cmp(jar.cookies[b].path.len, jar.cookies[a].path.len))
  inc jar.uses
  var field = ""
  for i in matched:
    let c = jar.cookies[i]
    let sep = if field.len > 0: "; " else: ""
    # One that does not fit is left out; a shorter one after it may still go.
    if "Cookie: ".len + field.len + sep.len + c.name.len + 1 + c.value.len >
       maxCookieLineBytes: continue
    field.add sep & c.name & "=" & c.value
    jar.cookies[i].lastUse = jar.uses
  req.headers.add("cookie", field)
