## navi/js client for js_policy.sh: deadlines, retries and cookies of one call.
import std/[times, strutils]
import navi/js

const Base = "http://127.0.0.1:9538"
var fails = 0

proc setTimeout(cb: proc (), ms: int) {.importjs: "setTimeout(#, #)".}
proc sleep(ms: int): Future[void] = newPromise(proc(done: proc()) = setTimeout(done, ms))

proc check(name: string, ok: bool, detail = "") =
  echo (if ok: "OK: " else: "FAIL: "), name, (if detail.len > 0: " [" & detail & "]" else: "")
  if not ok: inc fails

proc hits(): Future[int] {.async.} =
  let r = await newNavi().get(Base & "/hits")
  return parseInt(r.body)

template timesOut(name: string, limitMs: int, body: untyped) =
  ## `body` ends with a TimeoutError soon after `limitMs`.
  block:
    let start = epochTime()
    var got = "nothing"
    try: body
    except TimeoutError as e: got = "TimeoutError: " & e.msg
    except CatchableError as e: got = "another error: " & e.msg
    let ms = int((epochTime() - start) * 1000)
    check(name, got.startsWith("TimeoutError") and ms in limitMs - 50 .. limitMs + 1000,
          got & " after " & $ms & " ms")

proc newApi(total = 0, attempt = 0, limit = 0): Navi =
  var cfg = initNaviConfig()
  cfg.timeouts.total = total
  cfg.timeouts.attempt = attempt
  cfg.retry.limit = limit
  cfg.retry.maxDelay = 10
  cfg.throwHttpErrors = false
  newNavi(cfg)

proc asking(ctx: NaviContext): Future[void] {.async.} =
  for _ in 0 .. 4:
    try: await ctx.next()
    except TimeoutError: discard
  await ctx.next()

proc forEver(ctx: NaviContext): Future[void] {.async.} =
  while true:
    try:
      await ctx.next()
      if ctx.res.ok: return
    except CatchableError: discard

var unwound = 0
proc tidy(ctx: NaviContext): Future[void] {.async.} =
  try: await ctx.next()
  finally: inc unwound

proc cancelling(token: CancelToken): NaviMiddleware =
  ## Trips `token` before the third request.
  var seen = 0
  let step: NaviMiddleware = proc(ctx: NaviContext): Future[void] {.async.} =
    inc seen
    if seen == 3: token.cancel()
    await ctx.next()
  step

proc main() {.async.} =
  timesOut("timeouts.total, no answer", 500):
    discard await newApi(total = 500).get(Base & "/silent")
  timesOut("timeouts.total spans the retries of a silent server", 700):
    discard await newApi(total = 700, attempt = 300, limit = 9).get(Base & "/silent")
  # (after one answer, and well before the next: one that comes just in time is returned)
  timesOut("timeouts.total ends the retries of a status", 300):
    discard await newApi(total = 300, limit = 50).get(Base & "/busy")
  block:
    let api = newApi(total = 2000, limit = 2)
    api.config.retry.maxDelay = 60_000
    let start = epochTime()
    let r = await api.get(Base & "/later")
    check("a Retry-After beyond timeouts.total returns the answer at once",
          r.status == 503 and epochTime() - start < 1.5)
  block:
    let api = newApi(total = 600)
    api.config.middleware.add asking
    timesOut("a middleware that asks again gets no more of it", 600):
      discard await api.get(Base & "/silent")

  # A loop around `next` without an end (#641). The runtime must not hang on it either.
  for path in ["/silent", "/drop"]:
    let api = newApi(total = 300)
    unwound = 0
    api.config.middleware = @[NaviMiddleware(tidy), forEver]
    timesOut("a middleware that asks again for ever, " & path, 300):
      discard await api.get(Base & path)
    let sent = await hits()
    await sleep(200)
    check("it is ended with the call", unwound == 1 and await(hits()) == 0,
          $unwound & ", " & $sent & " requests")
  block:
    let api = newApi()
    let token = newCancelToken()
    api.config.middleware = @[NaviMiddleware(forEver), cancelling(token)]
    var got = "nothing"
    try: discard await api.get(Base & "/later", cancel = token)
    except RequestCancelledError: got = "cancelled"
    except CatchableError as e: got = e.msg
    let n = await hits()
    check("cancel() ends it too", got == "cancelled" and n == 2, got & ", " & $n & " requests")

  for (total, attempt) in [(500, 0), (0, 500), (5000, 500)]:
    let what = "total " & $total & ", attempt " & $attempt
    timesOut("stream(), no answer, " & what, 500):
      discard await newApi(total, attempt).stream(GET, Base & "/silent")
    timesOut("stream(), the body, " & what, 500):
      let s = await newApi(total, attempt).stream(GET, Base & "/drip")
      while (await s.readChunk()).len > 0: discard

  discard await hits()
  for noReplay in [false, true]:
    let api = newApi(limit = 2)
    api.config.retry.noReplay = noReplay
    try: discard await api.get(Base & "/drop")
    except IOError: discard
    let n = await hits()
    check("noReplay " & $noReplay, (if noReplay: n == 1 else: n > 1), $n & " requests")

  block:
    let r = await newApi(limit = 3).get(Base & "/token")
    check("a retry sends the cookies of the answer before it", r.body == "t=2",
          $r.status & " " & r.body)

  block:
    let api = newApi()
    let r = await api.get(Base & "/bad-date")
    var names = ""
    for c in api.cookies: names.add c.name
    check("a malformed date does no harm, and a two-digit year deletes the cookie",
          r.status == 200 and names == "a", names)

  block:
    let api = newApi()
    api.config.prefixUrl = Base & "/v1?k=1"
    check("a prefixUrl with a query", (await api.get("users")).body == "/v1/users?k=1")

  if fails == 0: echo "all checks passed"

discard main()
