## Everything the chronos client offers can be used in a plain chronos `{.async.}` proc,
## which allows no exception but a `CatchableError`. The proof is that this compiles; none
## of it runs.
import unittest
import std/[json, options, tables]
import navi/chronos
import navi/chronos/mw

type Thing = object
  id: int

proc bySink(chunk: string): Future[bool] {.async.} = return true
proc bySinkVoid(chunk: string): Future[void] {.async.} = discard
proc more(): Future[string] {.async.} = return ""

proc clients(): Future[void] {.async.} =
  var cfg = initNaviConfig()
  cfg.middleware = @[bearer("t"), basic("u", "p"), cache(), rateLimit(1.0), concurrencyLimit(1)]
  cfg.auth = digestAuth("u", "p")
  cfg.middleware.add proc(ctx: NaviContext) {.async.} =
    ctx.req.url = parseUrl("http://x.test/")
    discard ctx.client.config
    await ctx.next()
    discard ctx.res.data
  let api = newNavi(cfg).extend(initNaviConfig())
  api.config.tls.clearTlsSecrets()
  api.clearTlsSecrets()
  for c in api.cookies: discard c.name
  await api.close()

proc requests(api: Navi) {.async.} =
  let cancel = newCancelToken()
  let res = await api.get("x", params = {"a": "b"}, cancel = cancel)
  discard (res.data, res.text, res.ok, $res.headers.get("a"))
  discard await api.get("x", params = {"a": "b"}.toTable, sink = bySink)
  discard await api.get("x", sink = bySinkVoid)
  discard await api.head("x")
  discard await api.delete("x")
  discard await api.options("x")
  discard await api.post("x", body = %*{"a": 1})
  discard await api.put("x", body = Thing(id: 1))
  discard await api.patch("x", body = AsyncBodyProducer(more))
  discard await api.request(POST, "x", body = Multipart(@[field("a", "b")]))
  discard await api.request(POST, "x", body = proc(): string = "")
  discard await api.request(POST, "x", form = @{"a": "b"})
  cancel.cancel()

proc streams(api: Navi) {.async.} =
  let s = await api.stream.get("x")
  discard await api.stream.head("x")
  discard await api.stream.delete("x")
  discard await api.stream.options("x")
  discard await api.stream.post("x", body = AsyncBodyProducer(more))
  discard await api.stream.put("x", body = %*{"a": 1})
  discard await api.stream.patch("x", body = Thing(id: 1))
  discard await api.stream(GET, "x", trailersAtEnd = proc(): Headers = initHeaders())
  discard (s.status, s.reason, s.httpVersion, s.headers, s.ok, s.trailers, s.bodySent)
  discard await s.readChunk()
  s.each(chunk): discard chunk.len
  await s.drain(bySinkVoid)
  await s.close()
  let events = await api.sse("x")
  discard (events.httpVersion, events.lastEventId)
  discard (await events.next()).isSome
  events.each(event): discard event.data
  await events.close()

proc sockets(api: Navi) {.async.} =
  let ws = await api.websocket("x")
  discard ws.protocol
  await ws.send("x")
  await ws.ping()
  discard (await ws.receive()).data
  let reader = await ws.stream()
  discard await reader.readChunk()
  reader.each(chunk): discard chunk.len
  await reader.drain(bySinkVoid)
  ws.stream(writer): await writer.write("x")
  ws.streamBinary(writer): await writer.write("x")
  await ws.abort()
  await ws.close()

suite "the chronos client in a plain async proc (#514)":
  test "every call should raise nothing but CatchableError":
    check clients is proc and requests is proc and streams is proc and sockets is proc
