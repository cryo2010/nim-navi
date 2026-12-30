## Backend-agnostic HTTP response cache core (an RFC 9111 subset for a private
## client cache). No I/O, no async, no `NaviContext` -- pure decisions over
## `Request`/`Response` so the sync and async middleware factories share it.
##
## Scope: caches safe methods (GET/HEAD) with cacheable statuses; computes
## freshness from `Cache-Control: max-age` / `Expires` (honoring `no-store`,
## `no-cache`, `private`); revalidates stale entries with `If-None-Match` /
## `If-Modified-Since` and refreshes them on a 304. `Vary` is honored by keying on
## the named request headers (a `Vary: *` response is never stored). Not a shared
## proxy cache: `s-maxage` and request-directive nuances beyond `no-store` are out
## of scope.
##
## The server picks what is stored and for how long, so the store is bounded in bytes and
## entries, and drops what was not used for the longest time.

import std/[times, tables, strutils]
import ../../core/[request, response, headers, url]

type
  CacheEntry = ref object
    status: int
    reason, httpVersion: string
    headers: Headers
    body: string
    storedAt: Time          ## when we cached (for age)
    lifetime: int           ## freshness lifetime in seconds (0 = must revalidate)
    noCache: bool           ## response `Cache-Control: no-cache`: always revalidate
    etag: string            ## validator for If-None-Match
    lastModified: string    ## validator for If-Modified-Since
    vary: seq[string]       ## request header names this entry varies on
    varyKey: string         ## the values of those headers at store time

  Link = object
    ## The neighbours in a ring of slots.
    prev, next: int

  Slot = object
    key: string
    entry: CacheEntry
    size: int
    recent: Link            ## ring of all entries by last use, from slot 0

  CacheStore* = ref object
    ## In-memory response cache, captured by the `cache()` middleware factory. Bounded by
    ## `maxBytes` and `maxEntries`; the least recently used entry goes first.
    maxBytes, maxEntries: int
    bytes: int
    slots: seq[Slot]        ## 0 is no entry but the start of the `recent` ring: next is
                            ## the newest, prev the oldest
    free: seq[int]          ## slots not in use
    index: Table[string, int]       ## key -> slot

  Freshness* = enum fMiss, fFresh, fStale
  Lookup* = object
    ## Result of `lookup`: whether a usable/validatable entry exists.
    case kind*: Freshness
    of fFresh, fStale:
      entry: CacheEntry
    of fMiss: discard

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
  slotOverhead = 512        ## estimate: the slot, the entry and the tables
  fieldOverhead = 64        ## estimate: per header field

# --- the store ----------------------------------------------------------------

proc unlink(s: CacheStore, i: int) =
  let (before, after) = (s.slots[i].recent.prev, s.slots[i].recent.next)
  s.slots[before].recent.next = after
  s.slots[after].recent.prev = before

proc linkNewest(s: CacheStore, i: int) =
  let after = s.slots[0].recent.next
  s.slots[i].recent = Link(prev: 0, next: after)
  s.slots[0].recent.next = i
  s.slots[after].recent.prev = i

proc touch(s: CacheStore, i: int) =
  s.unlink(i)
  s.linkNewest(i)

proc remove(s: CacheStore, i: int) =
  s.unlink(i)
  s.index.del s.slots[i].key
  s.bytes -= s.slots[i].size
  s.slots[i] = Slot()
  s.free.add i

proc insert(s: CacheStore, key: string, e: CacheEntry) =
  ## `key` must not be in the store.
  var size = slotOverhead + 2 * key.len + e.body.len + e.varyKey.len +
             e.reason.len + e.httpVersion.len + e.etag.len + e.lastModified.len
  for (name, value) in e.headers.pairs: size += fieldOverhead + name.len + value.len
  for name in e.vary: size += fieldOverhead + name.len
  if size > s.maxBytes div 4: return
  while s.index.len >= s.maxEntries or s.bytes > s.maxBytes - size:
    s.remove(s.slots[0].recent.prev)
  let i = if s.free.len > 0: s.free.pop()
          else: (s.slots.setLen(s.slots.len + 1); s.slots.high)
  s.slots[i] = Slot(key: key, entry: e, size: size)
  s.bytes += size
  s.index[key] = i
  s.linkNewest(i)

proc len*(s: CacheStore): int = s.index.len
  ## The number of stored responses.

proc bytes*(s: CacheStore): int = s.bytes
  ## What the store counts against `maxBytes`.

# --- Cache-Control / header parsing ------------------------------------------

type CacheControl = object
  noStore: bool
  noCache: bool
  private: bool
  maxAge: int      ## -1 when unset

proc parseCacheControl(h: Headers): CacheControl =
  result.maxAge = -1
  for raw in h.getAll("cache-control"):
    for part in raw.split(','):
      let d = part.strip
      if d.len == 0: continue
      let eq = d.find('=')
      let name = (if eq < 0: d else: d[0 ..< eq]).toLowerAscii
      let val = (if eq < 0: "" else: d[eq + 1 .. ^1].strip(chars = {'"', ' '}))
      case name
      of "no-store": result.noStore = true
      of "no-cache": result.noCache = true
      of "private": result.private = true
      of "max-age":
        try: result.maxAge = parseInt(val)
        except ValueError: discard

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

proc primaryKey(req: Request): string = $req.verb & " " & $req.url

proc varyNames(resp: Response): seq[string] =
  for raw in resp.headers.getAll("vary"):
    for n in raw.split(','):
      let name = n.strip.toLowerAscii
      if name.len > 0: result.add name

proc varyKeyFor(req: Request, names: seq[string]): string =
  ## The request's values for the `Vary` header names, joined -- two requests
  ## share a cached entry only when these match.
  for name in names:
    result.add name & "=" & req.headers.getAll(name).join(",") & "\x00"

# --- freshness ----------------------------------------------------------------

proc freshnessLifetime(resp: Response, cc: CacheControl): int =
  ## Seconds the response may be served without revalidation. `max-age` wins;
  ## otherwise `Expires - Date` when both are present; otherwise 0 (revalidate).
  if cc.maxAge >= 0: return cc.maxAge
  let expires = parseHttpDate(resp.headers.get("expires"))
  if expires.isSome:
    let dateHdr = parseHttpDate(resp.headers.get("date"))
    let base = if dateHdr.isSome: dateHdr.get else: getTime()
    let secs = (expires.get - base).inSeconds
    return max(0, secs.int)
  0

proc currentAge(entry: CacheEntry, now: Time): int =
  max(0, (now - entry.storedAt).inSeconds.int)

# --- public decisions ---------------------------------------------------------

proc isCacheableRequest*(req: Request): bool =
  ## Only safe methods, and not when the caller asked to bypass the cache.
  if req.verb notin {GET, HEAD}: return false
  parseCacheControl(req.headers).noStore == false

proc lookup*(store: CacheStore, req: Request, now = getTime()): Lookup =
  ## Find a stored entry for `req` and classify it fresh / stale / miss. A stale
  ## entry with a validator can be revalidated (see `revalidationHeaders`).
  if not isCacheableRequest(req): return Lookup(kind: fMiss)
  let key = primaryKey(req)
  let i = store.index.getOrDefault(key)
  if i == 0: return Lookup(kind: fMiss)
  let e = store.slots[i].entry
  if varyKeyFor(req, e.vary) != e.varyKey: return Lookup(kind: fMiss)
  store.touch(i)
  if not e.noCache and currentAge(e, now) < e.lifetime:
    Lookup(kind: fFresh, entry: e)
  elif e.etag.len > 0 or e.lastModified.len > 0:
    Lookup(kind: fStale, entry: e)      # revalidatable
  else:
    Lookup(kind: fMiss)                 # stale and no validator: not usable

proc toResponse*(lk: Lookup): Response =
  ## The cached response to serve on a fresh hit (or after a 304 refresh).
  doAssert lk.kind in {fFresh, fStale}
  initResponse(lk.entry.status, lk.entry.reason, lk.entry.httpVersion,
               lk.entry.headers, lk.entry.body)

proc revalidationHeaders*(lk: Lookup): seq[(string, string)] =
  ## Conditional headers to add to the outgoing request for a stale entry.
  if lk.kind != fStale: return
  if lk.entry.etag.len > 0: result.add ("if-none-match", lk.entry.etag)
  if lk.entry.lastModified.len > 0:
    result.add ("if-modified-since", lk.entry.lastModified)

proc drop*(store: CacheStore, key: string) =
  let i = store.index.getOrDefault(key)
  if i != 0: store.remove(i)

proc storeResponse*(store: CacheStore, req: Request, resp: Response,
                    now = getTime()) =
  ## Store `resp` for `req` if it is cacheable; otherwise evict any stale entry
  ## for the key (a `no-store`/`private`/uncacheable response invalidates it).
  let key = primaryKey(req)
  let cc = parseCacheControl(resp.headers)
  let names = varyNames(resp)
  if resp.status notin cacheableStatuses or cc.noStore or cc.private or
     "*" in names or not isCacheableRequest(req):
    store.drop(key)
    return
  store.drop(key)
  store.insert(key, CacheEntry(
    status: resp.status, reason: resp.reason, httpVersion: resp.httpVersion,
    headers: resp.headers, body: resp.body, storedAt: now,
    lifetime: freshnessLifetime(resp, cc), noCache: cc.noCache,
    etag: resp.headers.get("etag"), lastModified: resp.headers.get("last-modified"),
    vary: names, varyKey: varyKeyFor(req, names)))

proc refreshOn304*(store: CacheStore, req: Request, resp304: Response,
                   now = getTime()): Response =
  ## Apply a 304 Not Modified: update the stored entry's freshness/validators from
  ## the 304's headers and return the stored response to serve. Falls back to the
  ## 304 itself if the entry vanished (should not happen in normal flow).
  let key = primaryKey(req)
  let i = store.index.getOrDefault(key)
  if i == 0: return resp304
  var e = CacheEntry()
  e[] = store.slots[i].entry[]
  let cc = parseCacheControl(resp304.headers)
  e.storedAt = now
  e.lifetime = freshnessLifetime(resp304, cc)
  e.noCache = cc.noCache
  # A 304 may carry updated headers (e.g. a new ETag / Cache-Control); apply them.
  e.headers = merge(e.headers, resp304.headers)
  if resp304.headers.contains("etag"): e.etag = resp304.headers.get("etag")
  store.drop(key)
  store.insert(key, e)
  initResponse(e.status, e.reason, e.httpVersion, e.headers, e.body)
