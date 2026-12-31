## The end of a call and its middleware on the chronos client: call_end_spec.nim, and the
## cancellation of the caller, which only this client has.
import unittest
import std/[monotimes, strutils, atomics]
from std/times import inMilliseconds
import navi/chronos {.all.}
import navi/chronos/mw
from navi/core/response import initResponse
import ./support_hops

const endBackend = "chronos"

template scenario(body: untyped) =
  proc run() {.async.} =
    {.cast(gcsafe).}:                      # `check` is annotated for neither
      {.cast(raises: [CatchableError]).}: body
  waitFor run()
template waitMs(ms: int): Duration = ms.milliseconds
template pause(ms: int) = await sleepAsync(ms.milliseconds)
template after(ms: int, body: untyped) =
  proc later() {.async.} =
    await sleepAsync(ms.milliseconds)
    body
  asyncSpawn later()
template middleware(name, ctx, body: untyped) =
  proc name(ctx: NaviContext): Future[void] {.async.} =
    {.cast(gcsafe).}: body

include ./call_end_spec

suite "a cancelled caller (chronos)":
  for (name, step) in {"for ever": NaviMiddleware(forEver), "ten times": tenTimes,
                       "not at all": fallback}:
    for total in [0, 60_000]:
      test "it ends one that asks again " & name & ", total " & $total:
        scenario:
          let api = newApi(total, step)
          hits.store(0)
          let call = api.get(origin & "/silent")
          while hits.load == 0: await sleepAsync(1.milliseconds)
          let start = Moment.now()
          await call.cancelAndWait()
          check call.cancelled
          check Moment.now() - start < 2.seconds
          await api.close()

  test "a middleware that cancels its next() waits for the inner one, and may try again":
    scenario:
      var tries, ended = 0
      var waited = false
      middleware(slowly, ctx):
        inc tries
        try: await ctx.next()
        except CancelledError as e:
          await sleepAsync(100.milliseconds)
          inc ended
          raise e
      middleware(impatient, ctx):
        let first = ctx.next()
        await sleepAsync(50.milliseconds)
        await first.cancelAndWait()
        waited = first.cancelled and ended == 1
        ctx.req.url = parseUrl(origin & "/ok")
        await ctx.next()
      let api = newApi(60_000, impatient, slowly)
      check (await api.get(origin & "/silent")).status == 200
      check waited and tries == 2
      await api.close()

  test "one that has ignored the cancellation of an outer middleware does not hold the end up":
    scenario:
      middleware(stubborn, ctx):
        while true:
          try: await sleepAsync(20.milliseconds)
          except CatchableError: discard
      middleware(impatient, ctx):
        discard await ctx.next().withTimeout(50.milliseconds)
      let api = newApi(300, impatient, stubborn)
      let call = api.get(origin & "/ok")
      check await call.join().withTimeout(5.seconds)
      check call.failed and call.error of TimeoutError
      await api.close()

  for total in [0, 60_000]:
    test "a reply that comes all the same does not undo it, limit " & $total & " (#649)":
      # An attempt whose last step was not to be cancelled, such as a close.
      scenario:
        let closing = newFuture[void]()
        proc attempt(): Future[ref Response] {.async.} =
          await noCancel closing
          result = new Response
          result[] = initResponse(503, "", "HTTP/1.1", initHeaders(), "")
        let abort = newAbort(total, nil)
        let guarded = guard(total, attempt(), nil, abort)
        let ending = guarded.cancelAndWait()
        await sleepAsync(10.milliseconds)
        check abort.cancelled                     # known before the attempt has ended
        closing.complete()
        await ending
        check guarded.cancelled
