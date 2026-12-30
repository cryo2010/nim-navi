## Idle-connection pool for HTTP keep-alive.
##
## Generic over the backend's `Conn` type. These operations are pure (no I/O,
## no await): they only move connections in and out of the idle set, so the
## same code serves every backend. Actually opening and closing connections
## stays with the backend, driven by the engine.
##
## Sizing knobs (all optional, 0 = unlimited):
##   * `maxIdlePerHost` -- idle connections kept per origin (default 8).
##   * `maxIdle`        -- idle connections kept across all origins.
##   * `idleTimeoutMs`  -- how long an idle connection may be pooled before it is
##     evicted. The pool has no timer: `popIdle` skips expired entries, and `reapExpired`
##     hands them back so the backend (which owns closing) can close them. `nextExpiry`
##     says when there will be one.
##
## A connection must also be quiet: open, with nothing waiting to be read. Bytes that
## arrive while no request is out are not an answer to the next one, though it would take
## them for it. `quiet`, the backend's test, is asked both when a connection is offered
## and when it is taken out. Bytes that arrive after the second look are beyond it. An
## http/2 connection only has to be usable, see `usableIdle`.
##
## Not thread-safe: intended for a single-threaded sync program or one async
## event loop, matching how a `Navi` client is used.

import std/[tables, monotimes, times]

type
  Entry[C] = tuple[conn: C, since: MonoTime]
  QuietTest*[C] = proc(conn: C): bool {.nimcall, gcsafe, raises: [].}
  Pool*[C] = ref object
    idle: Table[string, seq[Entry[C]]]
    expired: seq[C]              ## entries evicted by popIdle, awaiting close
    maxIdlePerHost: int
    maxIdle: int                 ## global idle cap; 0 = unlimited
    idleTimeoutMs*: int          ## max idle lifetime; 0 = no timeout
    reaping*: bool               ## the backend has a task that calls `reapExpired`
    closed: bool                 ## drained for good: takes nothing back
    quiet: QuietTest[C]          ## nil = every connection passes

proc newPool*[C](maxIdlePerHost = 8, maxIdle = 0, idleTimeoutMs = 0,
                 quiet: QuietTest[C] = nil): Pool[C] =
  Pool[C](idle: initTable[string, seq[Entry[C]]](),
          maxIdlePerHost: maxIdlePerHost, maxIdle: maxIdle,
          idleTimeoutMs: idleTimeoutMs, quiet: quiet)

proc totalIdle[C](pool: Pool[C]): int =
  for conns in pool.idle.values: result += conns.len

proc idleCount*[C](pool: Pool[C], key: string): int =
  ## Number of pooled idle connections for `key` (observability/tests).
  if pool.idle.hasKey(key): pool.idle[key].len else: 0

proc expiredAt[C](pool: Pool[C], e: Entry[C], now: MonoTime): bool =
  pool.idleTimeoutMs > 0 and
    (now - e.since).inMilliseconds >= pool.idleTimeoutMs

proc isQuiet[C](pool: Pool[C], conn: C): bool =
  pool.quiet == nil or pool.quiet(conn)

proc popIdle*[C](pool: Pool[C], key: string): (bool, C) =
  ## Take a live idle connection for `key`, if one is available. Connections that
  ## have outlived `idleTimeoutMs` or are no longer quiet are skipped and moved to the
  ## reap list (drain it with `reapExpired` and close them).
  if not pool.idle.hasKey(key): return
  let now = getMonoTime()
  while pool.idle[key].len > 0:
    let e = pool.idle[key].pop()
    if pool.expiredAt(e, now) or not pool.isQuiet(e.conn):
      pool.expired.add(e.conn)          # evict, let the caller close it
    else:
      return (true, e.conn)

proc pushIdle*[C](pool: Pool[C], key: string, conn: C): bool =
  ## Offer a connection back to the pool. Returns false when the per-host or global
  ## idle cap is reached, `conn` is not quiet, or the pool was drained (a request that
  ## outlived the client's close), signalling the caller to close `conn` instead.
  if pool.closed: return false
  if not pool.idle.hasKey(key):
    pool.idle[key] = @[]
  if pool.idle[key].len >= pool.maxIdlePerHost:
    return false
  if pool.maxIdle > 0 and pool.totalIdle >= pool.maxIdle:
    return false
  if not pool.isQuiet(conn): return false
  pool.idle[key].add((conn, getMonoTime()))
  true

proc reapExpired*[C](pool: Pool[C]): seq[C] =
  ## Return and clear connections evicted by `popIdle` so the
  ## backend can close them. Also sweeps any currently-expired idle entries, so a
  ## caller can reap proactively without a preceding `popIdle`.
  if pool.idleTimeoutMs > 0:
    let now = getMonoTime()
    for conns in pool.idle.mvalues:
      var i = 0
      while i < conns.len:
        if pool.expiredAt(conns[i], now):
          pool.expired.add(conns[i].conn)
          conns.delete(i)
        else:
          inc i
  result = move(pool.expired)
  pool.expired = @[]

proc nextExpiry*[C](pool: Pool[C]): int =
  ## Milliseconds until the next idle connection has expired, or -1 if none will.
  result = -1
  if pool.idleTimeoutMs <= 0: return
  let now = getMonoTime()
  for conns in pool.idle.values:
    if conns.len > 0:                  # the oldest is the first
      let left = max(0, pool.idleTimeoutMs - int((now - conns[0].since).inMilliseconds))
      if result < 0 or left < result: result = left

iterator drain*[C](pool: Pool[C]): C =
  ## Yield every idle connection and empty the pool, for client shutdown. The
  ## caller closes each one; the backend (not this pure pool) owns closing. Any
  ## not-yet-reaped expired connections are yielded too, so none leak on close. The
  ## pool takes no connection after this: nobody would close it.
  pool.closed = true
  # Emptied before the first yield: an async caller awaits each close, and a request
  # running meanwhile must not find the connections still here.
  var conns = move pool.expired
  for entries in pool.idle.values:
    for e in entries: conns.add e.conn
  pool.idle.clear()
  for c in conns: yield c
