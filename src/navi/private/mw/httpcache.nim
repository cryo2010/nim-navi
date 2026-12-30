## Backend-agnostic HTTP response cache core (an RFC 9111 subset for a private
## client cache). No I/O, no async, no `NaviContext` -- pure decisions over
## `Request`/`Response` so the sync and async middleware factories share it.
##
## Scope: caches GET/HEAD without a body and with cacheable statuses; computes freshness
## from `Cache-Control: max-age` / `Expires` and `Age` (honoring `no-store`, `no-cache`,
## `private`), and honors the request directives; revalidates stale entries with
## `If-None-Match` / `If-Modified-Since` and refreshes them on a 304. `Vary` is honored by
## comparing the named request headers, as they are sent (a `Vary: *` response is never
## stored). An entry is only used for the credentials it was fetched with (`identity`).
## Unsafe methods invalidate (`invalidate`). Not a shared proxy cache: `s-maxage` is out
## of scope.
##
## The server picks what is stored and for how long, so the store is bounded in bytes and
## entries, and drops what was not used for the longest time.

import std/[times, tables, strutils, hashes]
import ../../core/[request, response, headers, url, cookies, digest, exchange]

type
  CacheEntry = ref object
    status: int
    reason, httpVersion: string
    headers: Headers
    body: string
    storedAt: Time          ## when we cached (for age)
    initialAge: int         ## seconds the response was old then (RFC 9111 4.2.3)
    lifetime: int           ## freshness lifetime in seconds (0 = must revalidate)
    noCache: bool           ## response `Cache-Control: no-cache`: always revalidate
    mustRevalidate: bool    ## not even a `max-stale` request gets it stale
    etag: string            ## validator for If-None-Match
    lastModified: string    ## validator for If-Modified-Since
    vary: seq[string]       ## request header names this entry varies on
    varyKey: string         ## hash of the values of those headers

  Link = object
    ## The neighbours in a ring of slots.
    prev, next: int

  Slot = object
    key, uri: string
    entry: CacheEntry
    size: int
    recent: Link            ## ring of all entries by last use, from slot 0
    kin: Link               ## ring of the entries for the same URI

  CacheStore* = ref object
    ## In-memory response cache, captured by the `cache()` middleware factory. Bounded by
    ## `maxBytes` and `maxEntries`; the least recently used entry goes first.
    maxBytes, maxEntries: int
    bytes: int
    slots: seq[Slot]        ## 0 is no entry but the start of the `recent` ring: next is
                            ## the newest, prev the oldest
    free: seq[int]          ## slots not in use
    index: Table[string, int]       ## key -> slot
    uris: Table[string, int]        ## URI -> one of its slots
    epochs: array[256, uint32]      ## counts invalidations, by hash of the URI

  Freshness* = enum fMiss, fFresh, fStale
  Lookup* = object
    ## Result of `lookup`: whether a usable/validatable entry exists.
    case kind*: Freshness
    of fFresh, fStale:
      entry: CacheEntry
      age: int
    of fMiss: discard

  Fetch* = object
    ## A request on its way for the cache (see `begin`).
    at*: Time
    uri: string
    epoch: uint32

proc newCacheStore*(maxBytes = 64 * 1024 * 1024, maxEntries = 10_000): CacheStore =
  ## A store for `cache()` that keeps at most `maxBytes` (bodies, headers, keys and an
  ## estimate of the overhead) in at most `maxEntries` responses, and drops the least
  ## recently used ones beyond that. A response over a quarter of `maxBytes` is not
  ## stored. Both limits must be positive.
  if maxBytes <= 0 or maxEntries <= 0:
    raise newException(ValueError,
      "navi: newCacheStore needs a positive maxBytes and maxEntries")
  CacheStore(maxBytes: maxBytes, maxEntries: maxEntries, slots: newSeq[Slot](1))

const
  cacheableStatuses = [200, 203, 204, 300, 301, 308, 404, 410]
  conditionals = ["if-none-match", "if-modified-since", "if-match",
                  "if-unmodified-since", "if-range"]
  maxVary = 32              ## header names; more than that counts as `*`
  forever = int(high(int32))
  slotOverhead = 512        ## estimate: the slot, the entry and the tables
  fieldOverhead = 64        ## estimate: per header field

# --- the store ----------------------------------------------------------------

template unlink(s: CacheStore, ring: untyped, i: int) =
  let (before, after) = (s.slots[i].ring.prev, s.slots[i].ring.next)
  s.slots[before].ring.next = after
  s.slots[after].ring.prev = before

template linkAfter(s: CacheStore, ring: untyped, at, i: int) =
  let after = s.slots[at].ring.next
  s.slots[i].ring = Link(prev: at, next: after)
  s.slots[at].ring.next = i
  s.slots[after].ring.prev = i

proc touch(s: CacheStore, i: int) =
  s.unlink(recent, i)
  s.linkAfter(recent, 0, i)

proc remove(s: CacheStore, i: int) =
  s.unlink(recent, i)
  if s.slots[i].kin.next == i:
    s.uris.del s.slots[i].uri
  else:
    s.uris[s.slots[i].uri] = s.slots[i].kin.next
    s.unlink(kin, i)
  s.index.del s.slots[i].key
  s.bytes -= s.slots[i].size
  s.slots[i] = Slot()
  s.free.add i

proc insert(s: CacheStore, key, uri: string, e: CacheEntry) =
  ## `key` must not be in the store.
  var size = slotOverhead + 2 * (key.len + uri.len) + e.body.len + e.varyKey.len +
             e.reason.len + e.httpVersion.len + e.etag.len + e.lastModified.len
  for (name, value) in e.headers.pairs: size += fieldOverhead + name.len + value.len
  for name in e.vary: size += fieldOverhead + name.len
  if size > s.maxBytes div 4: return
  while s.index.len >= s.maxEntries or s.bytes > s.maxBytes - size:
    s.remove(s.slots[0].recent.prev)
  let i = if s.free.len > 0: s.free.pop()
          else: (s.slots.setLen(s.slots.len + 1); s.slots.high)
  s.slots[i] = Slot(key: key, uri: uri, entry: e, size: size)
  s.bytes += size
  s.index[key] = i
  s.linkAfter(recent, 0, i)
  let kin = s.uris.getOrDefault(uri)
  if kin == 0:
    s.slots[i].kin = Link(prev: i, next: i)
    s.uris[uri] = i
  else:
    s.linkAfter(kin, kin, i)

proc len*(s: CacheStore): int = s.index.len
  ## The number of stored responses.

proc bytes*(s: CacheStore): int = s.bytes
  ## What the store counts against `maxBytes`.

# --- Cache-Control / header parsing ------------------------------------------

type CacheControl = object
  noStore, noCache, private, mustRevalidate, onlyIfCached: bool
  maxAge: int      ## -1 when unset
  minFresh: int
  maxStale: int    ## -1 when unset

proc parseSeconds(s: string): int =
  ## Delta-seconds (RFC 9111 1.2.2), -1 if `s` is none.
  if s.len == 0: return -1
  for c in s:
    if c notin Digits: return -1
    result = if result > (forever - 9) div 10: forever
             else: result * 10 + (ord(c) - ord('0'))

proc parseCacheControl(h: Headers): CacheControl =
  result.maxAge = -1
  result.maxStale = -1
  for raw in h.getAll("cache-control"):
    for part in raw.split(','):
      let (key, val, _) = splitParam(part.strip)
      case key.strip.toLowerAscii
      of "no-store": result.noStore = true
      of "no-cache": result.noCache = true
      of "private": result.private = true
      of "must-revalidate": result.mustRevalidate = true
      of "only-if-cached": result.onlyIfCached = true
      of "max-age":
        # A malformed value counts as stale, and of two the smaller one (4.2.1).
        let secs = max(0, parseSeconds(val.strip(chars = {'"', ' '})))
        result.maxAge = if result.maxAge < 0: secs else: min(result.maxAge, secs)
      of "min-fresh":
        result.minFresh = max(result.minFresh, parseSeconds(val.strip(chars = {'"', ' '})))
      of "max-stale":
        let v = val.strip(chars = {'"', ' '})
        result.maxStale = if v.len == 0: forever else: parseSeconds(v)
      else: discard

proc requestControl(h: Headers): CacheControl =
  result = parseCacheControl(h)
  if not h.contains("cache-control") and "no-cache" in h.get("pragma").toLowerAscii:
    result.noCache = true

const httpDateFormats = [
  "ddd, dd MMM yyyy HH:mm:ss 'GMT'",
  "ddd, dd-MMM-yyyy HH:mm:ss 'GMT'",
  "dddd, dd-MMM-yy HH:mm:ss 'GMT'",
]

proc parseHttpDate(s: string): Option[Time] =
  let t = s.strip
  if t.len == 0: return
  for fmt in httpDateFormats:
    try: return some(parse(t, fmt, utc()).toTime)
    except CatchableError: discard

# --- keying / vary ------------------------------------------------------------

proc uriKey(url: Url): string = url.originKey & url.requestTarget

proc identity*(config: NaviConfigBase, authorization: seq[string]): string =
  ## What else but the request decides about the answer: the credentials, i.e. the
  ## `Authorization` header or, without one, those of digest auth, and the settings that
  ## make a response of one client the wrong one for another. "" for none of it, else a
  ## hash, so that the store holds no credentials.
  var parts: string
  template part(name: char, value: string) =
    parts.add name & $value.len & ':' & value
  for value in authorization: part('a', value)
  if authorization.len == 0 and config.auth.kind == akDigest:
    part('u', config.auth.user)
    part('p', config.auth.pass)
  if config.unixSocket.len > 0: part('s', config.unixSocket)
  if config.tls.insecureSkipVerify: part('v', "")
  if not config.wantsDecompress: part('d', "")
  if config.redirectLimit <= 0: part('r', "")
  if parts.len == 0: "" else: sha256hex(parts)

proc entryKey*(req: Request, who = ""): string =
  $req.verb & " " & who & " " & uriKey(req.url)

proc varyNames*(resp: Response): seq[string] =
  ## What the response varies on, without `Authorization`: `identity` covers that.
  for raw in resp.headers.getAll("vary"):
    for n in raw.split(','):
      let name = n.strip.toLowerAscii
      if name.len == 0 or name == "authorization" or name in result: continue
      if result.len == maxVary: return @["*"]
      result.add name

proc varyKeyFor(req: Request, names: seq[string]): string =
  ## The request's values for the `Vary` header names, hashed since they may be cookies
  ## -- two requests share a cached entry only when these match.
  if names.len == 0: return
  var values: string
  for name in names:
    let all = req.headers.getAll(name)
    values.add name & ' ' & $all.len & ' '
    for value in all: values.add $value.len & ':' & value
  sha256hex(values)

# --- freshness ----------------------------------------------------------------

proc seconds(d: Duration): int = int(clamp(d.inSeconds, 0, int64(forever)))

proc freshnessLifetime(h: Headers, cc: CacheControl, now: Time): int =
  ## Seconds the response may be served without revalidation. `max-age` wins;
  ## otherwise `Expires - Date` when both are present; otherwise 0 (revalidate).
  if cc.maxAge >= 0: return cc.maxAge
  let expires = parseHttpDate(h.get("expires"))
  if expires.isSome:
    let dateHdr = parseHttpDate(h.get("date"))
    return seconds(expires.get - (if dateHdr.isSome: dateHdr.get else: now))
  0

proc initialAge(h: Headers, began, now: Time): int =
  ## How old the response was when it arrived (RFC 9111 4.2.3).
  let aged = max(0, parseSeconds(h.get("age").split(',')[0].strip))
  result = min(forever - aged, seconds(now - began)) + aged
  let date = parseHttpDate(h.get("date"))
  if date.isSome: result = max(result, seconds(now - date.get))

proc currentAge(entry: CacheEntry, now: Time): int =
  let stored = seconds(now - entry.storedAt)
  min(forever - stored, entry.initialAge) + stored

proc usable(e: CacheEntry, asked: CacheControl, age: int): bool =
  ## Whether the entry may be served without asking the server.
  if e.noCache or asked.noCache or (asked.maxAge >= 0 and age >= asked.maxAge):
    return false
  let left = e.lifetime - age
  if left > 0: left >= asked.minFresh
  else: asked.minFresh <= 0 and not e.mustRevalidate and -left <= asked.maxStale

# --- public decisions ---------------------------------------------------------

proc isCacheableRequest*(req: Request): bool =
  ## Whether the cache may answer `req` and store the response: only GET and HEAD
  ## without a body, not when the caller asked to bypass the cache, and not when they
  ## bring their own condition, whose answer is theirs.
  if req.verb notin {GET, HEAD} or req.carriesBody: return false
  for name in conditionals:
    if req.headers.contains(name): return false
  not parseCacheControl(req.headers).noStore

proc onlyIfCached*(req: Request): bool =
  parseCacheControl(req.headers).onlyIfCached

proc gatewayTimeout*(): Response =
  ## The answer to `only-if-cached` without a usable entry (RFC 9111 5.2.1.7).
  initResponse(504, "Gateway Timeout", "HTTP/1.1", initHeaders(), "")

proc asSent*(req: Request, jar: CookieJar, e: Exchange): Request =
  ## `req` as the server saw it, for `Vary`. Before it is sent, that is with the cookies
  ## the jar has now.
  result = req
  if e.answered:
    result.url = e.url
    result.headers = e.headers
    for name in conditionals: result.headers.del(name)     # ours, see `lookup`
  else:
    applyCookies(jar, result)

proc credentials*(req: Request, e: Exchange): seq[string] =
  ## The `Authorization` that `req` is or was sent with, before a digest answer.
  if e.answered: e.authorization else: req.headers.getAll("authorization")

proc lookup*(store: CacheStore, req: Request, who = "", now = getTime()): Lookup =
  ## Find a stored entry for `req` and classify it fresh / stale / miss. A stale
  ## entry with a validator can be revalidated (see `revalidationHeaders`).
  if not isCacheableRequest(req): return Lookup(kind: fMiss)
  let i = store.index.getOrDefault(entryKey(req, who))
  if i == 0: return Lookup(kind: fMiss)
  let e = store.slots[i].entry
  if varyKeyFor(req, e.vary) != e.varyKey: return Lookup(kind: fMiss)
  store.touch(i)
  let age = currentAge(e, now)
  if e.usable(requestControl(req.headers), age):
    Lookup(kind: fFresh, entry: e, age: age)
  elif e.etag.len > 0 or e.lastModified.len > 0:
    Lookup(kind: fStale, entry: e, age: age)      # revalidatable
  else:
    Lookup(kind: fMiss)                 # stale and no validator: not usable

proc toResponse*(lk: Lookup): Response =
  ## The cached response to serve on a fresh hit, with its current `Age`.
  doAssert lk.kind in {fFresh, fStale}
  result = initResponse(lk.entry.status, lk.entry.reason, lk.entry.httpVersion,
                        lk.entry.headers, lk.entry.body)
  result.headers["age"] = $lk.age

proc revalidationHeaders*(lk: Lookup): seq[(string, string)] =
  ## Conditional headers to add to the outgoing request for a stale entry.
  if lk.kind != fStale: return
  if lk.entry.etag.len > 0: result.add ("if-none-match", lk.entry.etag)
  if lk.entry.lastModified.len > 0:
    result.add ("if-modified-since", lk.entry.lastModified)

proc begin*(store: CacheStore, url: Url, now = getTime()): Fetch =
  ## To be called before a request for `url` is sent. An `invalidate` in the meantime
  ## makes the response one that may be older than the change.
  let uri = uriKey(url)
  Fetch(at: now, uri: uri, epoch: store.epochs[hash(uri) and 255])

proc overtaken*(store: CacheStore, f: Fetch): bool =
  store.epochs[hash(f.uri) and 255] != f.epoch

proc drop*(store: CacheStore, key: string) =
  let i = store.index.getOrDefault(key)
  if i != 0: store.remove(i)

proc storeResponse*(store: CacheStore, req: Request, resp: Response, who = "",
                    now = getTime(), began = now) =
  ## Store `resp` for `req` if it is cacheable; otherwise evict any stale entry
  ## for the key (a `no-store`/`private`/uncacheable response invalidates it). A server
  ## error says nothing about the entry. `began` is when the request was sent.
  if resp.status >= 500 or not isCacheableRequest(req): return
  let key = entryKey(req, who)
  store.drop(key)
  let cc = parseCacheControl(resp.headers)
  let names = varyNames(resp)
  if resp.status notin cacheableStatuses or cc.noStore or cc.private or
     "*" in names:
    return
  let e = CacheEntry(
    status: resp.status, reason: resp.reason, httpVersion: resp.httpVersion,
    headers: resp.headers, storedAt: now,
    initialAge: initialAge(resp.headers, began, now),
    lifetime: freshnessLifetime(resp.headers, cc, now), noCache: cc.noCache,
    mustRevalidate: cc.mustRevalidate,
    etag: resp.headers.get("etag"), lastModified: resp.headers.get("last-modified"),
    vary: names, varyKey: varyKeyFor(req, names))
  # Without a lifetime or a validator nothing could ever use it.
  if e.etag.len == 0 and e.lastModified.len == 0 and (e.lifetime == 0 or e.noCache):
    return
  e.body = resp.body
  store.insert(key, uriKey(req.url), e)

proc refreshed*(lk: Lookup, resp304: Response): Response =
  ## The stored response, with the header fields that a 304 Not Modified updates.
  doAssert lk.kind == fStale
  var stored = lk.entry.headers
  for name in ["age", "date"]: stored.del(name)       # of the message, not the content
  var update = resp304.headers
  for name in ["content-length", "content-encoding", "content-range",
               "transfer-encoding", "connection"]: update.del(name)
  initResponse(lk.entry.status, lk.entry.reason, lk.entry.httpVersion,
               merge(stored, update), lk.entry.body)

proc invalidate*(store: CacheStore, url: Url) =
  ## Drop every entry for `url`: any verb, credentials and `Vary` (RFC 9111 4.4).
  let uri = uriKey(url)
  inc store.epochs[hash(uri) and 255]
  while true:
    let i = store.uris.getOrDefault(uri)
    if i == 0: break
    store.remove(i)

proc invalidateNamed*(store: CacheStore, url: Url, resp: Response) =
  ## Drop the entries for what the response to an unsafe request for `url` names in
  ## `Location` and `Content-Location`, on the same origin only.
  for name in ["location", "content-location"]:
    for value in resp.headers.getAll(name):
      try:
        let named = resolve(url, value)
        if named.originKey == url.originKey: store.invalidate(named)
      except CatchableError: discard        # no URL that anything is stored for
