## Second client of js_hostile.sh: a call that is over leaves nothing behind that keeps the
## program running. Under Node, which ends by itself when nothing is pending, so this has no
## `process.exit`, as the other client does.
import navi/js

const Base = "http://127.0.0.1:9540"

proc setTimeout(cb: proc (), ms: int) {.importjs: "setTimeout(#, #)".}
proc after(ms: int): Future[void] = newPromise(proc(done: proc()) = setTimeout(done, ms))

proc main() {.async.} =
  let api = newNavi()
  api.config.timeouts.total = 20_000
  api.config.timeouts.attempt = 20_000
  doAssert (await api.get(Base & "/ok?x")).body == "x"
  discard await api.stream.get(Base & "/ok?x")               # dropped, with its body unread
  let whole = await api.stream.get(Base & "/ok?x")
  while (await whole.readChunk()).len > 0: discard
  let token = newCancelToken()
  let pending = api.get(Base & "/busy", cancel = token)      # backs off for 5 s
  {.emit: "`pending`.catch(() => {});".}
  await after(300)
  token.cancel()
  try:
    discard await pending
    doAssert false, "nothing was raised"
  except RequestCancelledError: discard
  let events = await api.sse(Base & "/events")
  doAssert (await events.next()).isSome
  events.close()
  for url in [Base & "/ok", "http://127.0.0.1:1/"]:
    try: discard await api.sse(url)
    except IOError: discard
  try: discard await api.websocket("ws://127.0.0.1:9540/ok")
  except IOError: discard
  # Runs only if something else still keeps the program.
  {.emit: """setTimeout(() => { console.log('failed: the program goes on'); process.exit(1); }, 10_000).unref();
process.on('exit', (code) => { if (code === 0) console.log('js exit: all checks passed'); });""".}

discard main()
