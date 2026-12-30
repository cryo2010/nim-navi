## End-to-end test of the sync entry module against an in-process TCP server.

import unittest
import std/[net, os, strutils, tables, times, monotimes]
import navi
import navi/core/pool
import navi/core/response  # for the `response.TimeoutError` qualifier
from std/asyncfutures import Future  # only the type, for the async-producer rejection test
from navi/proto/h1 import h1CoalesceSize  # the streamed-upload write-buffer cap
import ./support

# Middleware are closures, so config is captured by a factory (no module globals).
proc authMw(headerValue: string, observed: ref int): NaviMiddleware =
  result = proc(ctx: NaviContext) =
    ctx.req.headers["authorization"] = headerValue  # before  (captures headerValue)
    ctx.next()
    observed[] = ctx.res.status                      # after   (captures observed)
proc cannedMw(status: int, body: string): NaviMiddleware =
  result = proc(ctx: NaviContext) =                  # short-circuit: never calls next
    ctx.res = initResponse(status, "Short", "", initHeaders(), body)

proc serve(portOut: ptr int) {.thread.} =
  var server = newSocket()
  server.setSockOpt(OptReuseAddr, true)
  server.bindAddr(Port(0), "127.0.0.1")
  server.listen()
  portOut[] = server.getLocalAddr()[1].int
  var client: Socket
  server.accept(client)
  var req = ""
  while "\r\n\r\n" notin req:
    let b = client.recv(1)
    if b.len == 0: break                 # the client hung up
    req.add b
  let body = """{"ok":true}"""
  client.send("HTTP/1.1 200 OK\r\n" &
              "Content-Type: application/json\r\n" &
              "Content-Length: " & $body.len & "\r\n\r\n" & body)
  client.close()
  server.close()

suite "sync entry end to end":
  test "get should return a parsed response":
    var port = 0
    var th: Thread[ptr int]
    createThread(th, serve, addr port)
    while port == 0: sleep(5)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    check res.ok
    check res.headers.get("content-type") == "application/json"
    check res.data["ok"].getBool()
    joinThread(th)

  test "a strict http={H2} request should raise ProtocolError on an h1 origin":
    # A plaintext origin cannot negotiate h2 (no ALPN), so the request is served
    # over HTTP/1.1; strict selection (config.http = {H2}) rejects the downgrade.
    var port = 0
    var th: Thread[ptr int]
    createThread(th, serve, addr port)
    while port == 0: sleep(5)

    var c = initNaviConfig()
    c.http = {H2}
    let api = newNavi(c)
    expect response.ProtocolError:
      discard api.get("http://127.0.0.1:" & $port & "/")
    joinThread(th)

  test "get should reuse a pooled connection for the same origin":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 2, accepts = addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    let first = api.get(key & "/")
    check first.status == 200
    check first.body == "n=0"
    check api.pool.idleCount(key) == 1  # connection returned to the pool

    let second = api.get(key & "/")
    check second.status == 200
    check second.body == "n=1"
    joinThread(th)
    check accepts == 1  # both requests used the one connection

  test "a reused pooled connection adopts the current config read timeout (#360)":
    # navi's live-config contract: `client.config.timeouts.*` are read per request.
    # A connection opened with no read timeout, then reused after the config lowers
    # `timeouts.read`, must trip at the NEW timeout, not hang on the stale (0) value.
    var port = 0
    var th: Thread[KeepAliveStallCtx]
    startKeepAliveStall(th, port, stallMs = 8000)   # stall well past the new read bound

    let api = newNavi()                             # opened with timeouts.read == 0
    let key = "http://127.0.0.1:" & $port
    check api.get(key & "/").status == 200          # conn 1, then pooled
    check api.pool.idleCount(key) == 1

    api.config.timeouts.read = 400                  # tighten the LIVE config
    let t0 = getMonoTime()
    var raised = false
    try:
      discard api.get(key & "/")                    # reuses the pooled conn; server is silent
    except response.TimeoutError:
      raised = true
    let elapsed = (getMonoTime() - t0).inMilliseconds.int
    check raised                                    # the new read timeout fired
    check elapsed < 4000                            # near the 400ms bound, not the 8s stall
    joinThread(th)

  test "an idempotent request is replayed on a fresh connection when the pooled one was closed before any response":
    # The keep-alive race: the server closes a pooled connection just as the client
    # reuses it. The failure comes before any response byte -- ambiguous, since
    # the bytes were written. An idempotent method (PUT) is safe to replay, so it lands
    # on a fresh connection; a non-idempotent POST would NOT be replayed here without an
    # Idempotency-Key (Go net/http line; RFC 9110 9.2.2).
    var port = 0
    var accepts = 0
    var th: Thread[StaleCtx]
    startStalePooled(th, port, addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    check api.get(key & "/").status == 200      # conn 1, then pooled
    check api.pool.idleCount(key) == 1

    let r = api.put(key & "/submit", body = "data")
    check r.status == 200
    check r.body == "replayed:data"             # served on the fresh connection
    joinThread(th)
    check accepts == 2                           # a second connection was opened

  test "a streamed non-idempotent request is not replayed on a stale pooled connection (at-most-once)":
    # The sync streaming path (openStream) must honor the same at-most-once rule as the
    # buffered path and the async streaming twin: a POST whose reused pooled connection
    # dropped before any response is NOT replayed. Previously the sync streaming pooled
    # branch fell through to a fresh connect unconditionally, replaying it.
    var port = 0
    var accepts = 0
    var th: Thread[StaleCtx]
    startStaleNoRetry(th, port, addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    check api.get(key & "/").status == 200       # conn 1, then pooled
    expect response.KeepAliveRaceError:
      discard api.stream(POST, key & "/submit")
    joinThread(th)
    check accepts == 1                            # sent once, never replayed

  test "a buffered request raises on a premature close mid-body (length-delimited)":
    var port = 0
    var th: Thread[ServerCtx]
    startTruncated(th, port, bodyBytes = 10)     # declares CL 100, sends 10, then closes
    var cfg = initNaviConfig()
    cfg.retry.limit = 0                          # no retry: observe the truncation directly
    let api = newNavi(cfg)
    expect IOError:                              # not a silent 200 with a 10-byte body
      discard api.get("http://127.0.0.1:" & $port & "/")
    joinThread(th)

  test "a buffered request raises on a truncated chunked body":
    var port = 0
    var th: Thread[ServerCtx]
    startTruncatedChunked(th, port)              # one chunk, no terminating 0-chunk, close
    var cfg = initNaviConfig()
    cfg.retry.limit = 0
    let api = newNavi(cfg)
    expect IOError:
      discard api.get("http://127.0.0.1:" & $port & "/")
    joinThread(th)

  test "a streaming request raises (not hangs) on a premature close mid-body":
    var port = 0
    var th: Thread[ServerCtx]
    startTruncated(th, port, bodyBytes = 10)
    let api = newNavi()
    # verb-as-argument full-control form (the `api.stream.get` view is sugar over it):
    # kept here so the underlying `stream(client, verb, ...)` layer keeps runtime coverage.
    let handle = api.stream(GET, "http://127.0.0.1:" & $port & "/")
    check handle.status == 200                   # headers arrived fine
    expect IOError:                              # draining the short body must raise,
      handle.each(chunk): discard                # not spin forever
    joinThread(th)

  test "sync retries stop at the total deadline instead of exhausting the retry limit":
    # The server always answers 503 (retryable), so only the total-deadline budget
    # can stop the loop. With a high retry limit but a tight `total`, the client must
    # give up early -- surfacing the last 503 -- rather than running every attempt
    # with its backoff sleeps (which would blow past `total`). Regression for #359.
    var port = 0
    var count = 0
    var th: Thread[ServerCtx]
    startAlways503(th, port, addr count)

    var cfg = initNaviConfig()
    cfg.retry.limit = 10                   # would be 11 attempts if the deadline were ignored
    # The waits are 100, 200, 400 and 800 ms, then 1600, which cannot fit. That leaves the
    # five requests 800 ms, so that a runner that stalls does not run into the total.
    cfg.timeouts.total = 2300
    cfg.throwHttpErrors = false            # inspect the surfaced 503 rather than raise on it
    let api = newNavi(cfg)

    let started = epochTime()
    let res = api.get("http://127.0.0.1:" & $port & "/")
    let elapsedMs = (epochTime() - started) * 1000

    check res.status == 503                # last response surfaced, not raised
    check count < 11                       # did NOT run the full retry limit
    check count <= 5                       # what fits before the budget lapses
    check elapsedMs < 2300                 # it gave up instead of waiting for the total

    api.close()                            # drop the connection so the server loop exits
    joinThread(th)

  test "a per-attempt timeout is retried while the total budget allows it (#375)":
    # Each attempt stalls (the server never replies), so the per-attempt deadline
    # fires; with total unbounded and GET retryable, that timeout is retried until
    # the retry limit, opening a fresh connection each time. So the server sees
    # limit+1 attempts, then the final per-attempt timeout propagates. This is the
    # distinguishing #375 behavior: an attempt timeout is retryable, unlike `total`.
    var port = 0
    var count = 0
    var th: Thread[ServerCtx]
    startHangCount(th, port, conns = 3, count = addr count)   # limit(2)+1 attempts

    var cfg = initNaviConfig()
    cfg.retry.limit = 2
    cfg.timeouts.attempt = 150             # each try is abandoned after ~150ms
    cfg.timeouts.total = 0                 # unbounded: only `attempt` + the limit bound it
    let api = newNavi(cfg)

    var raised = false
    let started = epochTime()
    try:
      discard api.get("http://127.0.0.1:" & $port & "/")
    except response.TimeoutError:
      raised = true
    let elapsedMs = (epochTime() - started) * 1000

    check raised                           # the final attempt's timeout surfaced
    check count == 3                       # retried per attempt: limit(2) + 1 attempts
    check elapsedMs < 2000                 # ~3x150ms + backoff, nowhere near a hang
    joinThread(th)

  test "attempt=0 leaves the whole request bounded only by total (#375)":
    # With no per-attempt cap, behavior is unchanged: a wedged server is bounded by
    # `total` alone, which is terminal (one attempt, no per-attempt retry loop).
    var port = 0
    var th: Thread[ServerCtx]
    startHang(th, port)                    # accepts, reads, never replies (one conn)

    var cfg = initNaviConfig()
    cfg.timeouts.total = 150               # the only bound; attempt defaults to 0
    let api = newNavi(cfg)

    var raised = false
    let started = epochTime()
    try:
      discard api.get("http://127.0.0.1:" & $port & "/")
    except response.TimeoutError:
      raised = true
    let elapsedMs = (epochTime() - started) * 1000

    check raised
    check elapsedMs < 500                  # fired near the 150ms total, not the 600ms hold
    joinThread(th)

  test "close should drain the connection pool":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 2, accepts = addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    discard api.get(key & "/")
    check api.pool.idleCount(key) == 1     # pooled after the request
    api.close()
    check api.pool.idleCount(key) == 0     # drained (and the socket closed)
    joinThread(th)

  test "a client dropped without close should still close its pooled connections":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 1, accepts = addr accepts)
    let key = "http://127.0.0.1:" & $port

    # Keep a handle to the pool, then let the client go out of scope WITHOUT
    # close(): its =destroy leak-guard must drain (and close) the pooled connection.
    let pool = block:
      let api = newNavi()
      check api.get(key & "/").status == 200
      check api.pool.idleCount(key) == 1   # pooled, not yet closed
      api.pool                             # `api` is unreferenced past here -> destroyed
    check pool.idleCount(key) == 0         # the destructor drained and closed it
    joinThread(th)

  test "stream should expose headers before the body and deliver it via each":
    var port = 0
    var th: Thread[ServerCtx]
    startServer(th, port)  # responds with {"ok":true}, content-length 11

    let api = newNavi()
    var collected = ""
    let res = api.stream.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200         # headers available before the body is drained
    res.each(chunk): collected.add chunk
    check collected == """{"ok":true}"""
    joinThread(th)

  test "stream should return the connection to the pool after a full drain":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 2, accepts = addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    var got = ""
    block:
      let res = api.stream.get(key & "/")
      check res.status == 200
      check api.pool.idleCount(key) == 0   # checked out while the handle is live
      res.each(chunk): got.add chunk
    check got == "n=0"
    check api.pool.idleCount(key) == 1     # returned to the pool after a full drain
    check api.get(key & "/").body == "n=1" # ...and reused
    joinThread(th)
    check accepts == 1                      # both requests used the one connection

  test "stream should close (not pool) the connection when the drain fails":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 1, accepts = addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    var raised = false
    let res = api.stream.get(key & "/")
    check res.status == 200
    try:
      res.each(chunk): raise newException(ValueError, "consumer failed")
    except ValueError: raised = true
    check raised                            # the block's error propagates out of each
    check api.pool.idleCount(key) == 0      # a failed drain closes, never pools
    joinThread(th)

  test "readChunk should deliver the body in order and end by pooling the connection":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 2, accepts = addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    let res = api.stream.get(key & "/")
    check res.status == 200
    var body = ""
    while (let c = res.readChunk(); c.len > 0):   # break-friendly pull loop
      body.add c
    check body == "n=0"
    check api.pool.idleCount(key) == 1      # full read to EOF returns it to the pool
    check api.get(key & "/").body == "n=1"  # ...and it is reused
    joinThread(th)
    check accepts == 1

  test "a readChunk stream dropped before EOF should be closed by the guard":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 1, accepts = addr accepts)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    let pool = block:
      let res = api.stream.get(key & "/")
      discard res.readChunk()               # read a chunk but do not reach EOF
      api.pool                              # res dropped here without finishing
    check pool.idleCount(key) == 0          # not pooled: the guard closed it
    joinThread(th)

  test "sse should parse events from an event-stream and end when the server closes":
    var port = 0
    let payload = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" &
                  "Connection: close\r\n\r\n" &
                  "retry: 1000\n" &
                  "event: greeting\ndata: hello\n\n" &
                  ": keep-alive\n\n" &
                  "data: line1\ndata: line2\nid: 7\n\n"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    let s = api.sse("http://127.0.0.1:" & $port & "/", reconnect = false)
    var events: seq[SseEvent]
    s.each(ev): events.add ev             # ends when the server closes (reconnect off)
    joinThread(th)
    check events.len == 2
    check events[0].event == "greeting" and events[0].data == "hello"
    check events[0].retry == 1000
    check events[1].data == "line1\nline2" and events[1].id == "7"
    check s.lastEventId() == "7"

  test "sse should reject a non-event-stream response":
    var port = 0
    let payload = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" &
                  "Content-Length: 2\r\nConnection: close\r\n\r\nhi"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    expect IOError:
      discard api.sse("http://127.0.0.1:" & $port & "/", reconnect = false)
    joinThread(th)

  test "sse each should support break":
    var port = 0
    let payload = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" &
                  "Connection: close\r\n\r\ndata: 1\n\ndata: 2\n\ndata: 3\n\n"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    let s = api.sse("http://127.0.0.1:" & $port & "/", reconnect = false)
    var got: seq[string]
    s.each(ev):
      got.add ev.data
      if ev.data == "2": break            # a real loop, so break works
    s.close()
    joinThread(th)
    check got == @["1", "2"]

  test "streaming upload should send a chunked body the server reassembles":
    var port = 0
    var th: Thread[ServerCtx]
    startUploadEcho(th, port)

    let api = newNavi()
    let parts = @["hello ", "streaming ", "world"]
    var i = 0
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/",
      body = BodyProducer(proc(): string =
        if i < parts.len:
          result = parts[i]
          inc i))
    check res.status == 200
    check res.body == "hello streaming world"
    joinThread(th)

  test "a 303 that drops a streamed upload should send the next hop bodiless (#395)":
    # The sync analog of the async producer case: once the rewrite drops the body,
    # the hop is a plain GET with no Transfer-Encoding, no Content-Length and no bytes.
    var port = 0
    var th: Thread[ServerCtx]
    startUploadRedirect(th, port, 303)

    let api = newNavi()
    let parts = @["alpha ", "beta ", "gamma"]
    var i = 0
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/",
      body = BodyProducer(proc(): string =
        if i < parts.len:
          result = parts[i]
          inc i))
    check res.status == 200
    check res.body == "arrived"
    check res.headers.get("x-echo-hop1-body") == "alpha beta gamma"
    check res.headers.get("x-echo-method") == "GET"
    check res.headers.get("x-echo-transfer-encoding") == ""
    check res.headers.get("x-echo-content-length") == ""
    check res.headers.get("x-echo-hop2-bytes") == "0"
    joinThread(th)

  test "a 307 must not replay a streamed upload: the 3xx is surfaced (#295)":
    var port = 0
    var th: Thread[ServerCtx]
    startUploadRedirect(th, port, 307)

    var cfg = initNaviConfig()
    cfg.throwHttpErrors = false
    let api = newNavi(cfg)
    let parts = @["alpha ", "beta ", "gamma"]
    var i = 0
    let res = api.request(PUT, "http://127.0.0.1:" & $port & "/",
      body = BodyProducer(proc(): string =
        if i < parts.len:
          result = parts[i]
          inc i))
    check res.status == 307           # preserved body + spent producer: not followed
    check res.headers.get("location") == "/final"
    joinThread(th)

  test "a streamed upload of many tiny chunks should coalesce into few wire chunks (#299)":
    var port = 0
    var th: Thread[ServerCtx]
    var chunks = 0
    startUploadEcho(th, port, addr chunks)

    let api = newNavi()
    var left = 1000
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/",
      body = BodyProducer(proc(): string =
        if left > 0:
          result = "0123456789"
          dec left))
    check res.status == 200
    check res.body == "0123456789".repeat(1000)   # every byte, in order
    joinThread(th)
    # 10 KB of body fits one 16 KiB buffer, so the 1000 producer chunks leave as a
    # single chunk frame in a single write instead of 1000 of each.
    check chunks == 1

  test "a streamed upload should send a large producer chunk unbuffered (#299)":
    var port = 0
    var th: Thread[ServerCtx]
    var chunks = 0
    startUploadEcho(th, port, addr chunks)

    let big = "x".repeat(20 * 1024)               # over the coalescing target
    let parts = @["head", big, "tail"]
    let api = newNavi()
    var i = 0
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/",
      body = BodyProducer(proc(): string =
        if i < parts.len:
          result = parts[i]
          inc i))
    check res.status == 200
    check res.body == "head" & big & "tail"
    joinThread(th)
    # "head" is flushed to make way for the big chunk, which is framed on its own;
    # "tail" rides with the terminator.
    check chunks == 3

  test "the coalescing buffer should never be framed above h1CoalesceSize (#299)":
    var port = 0
    var th: Thread[ServerCtx]
    var chunks = 0
    var biggest = 0
    startUploadEcho(th, port, addr chunks, addr biggest)

    # Two chunks that each fit the buffer but together overflow it: the second
    # must flush the first BEFORE appending, so neither frame exceeds the cap.
    let half = "y".repeat(h1CoalesceSize - 1)
    let parts = @[half, half]
    let api = newNavi()
    var i = 0
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/",
      body = BodyProducer(proc(): string =
        if i < parts.len:
          result = parts[i]
          inc i))
    check res.status == 200
    check res.body == half & half
    joinThread(th)
    check chunks == 2                    # not one frame of 2 * (16 KiB - 1)
    check biggest == h1CoalesceSize - 1  # a framed buffer stays inside one record

  test "the client should connect over IPv6 loopback":
    var port = 0
    var th: Thread[ServerCtx]
    startServer(th, port, ipv6 = true)

    let api = newNavi()
    let res = api.get("http://[::1]:" & $port & "/")
    check res.status == 200
    check res.data["ok"].getBool()
    joinThread(th)

  test "the client should transparently decompress a gzip response body":
    var port = 0
    # gzip -n of {"ok":true}
    let gz = hexToBytes("1f8b0800000000000003ab56cacf56b22a292a4dad0500905fd4a70b000000")
    let payload = "HTTP/1.1 200 OK\r\n" &
                  "Content-Encoding: gzip\r\n" &
                  "Content-Length: " & $gz.len & "\r\n" &
                  "Connection: close\r\n\r\n" & gz
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    check res.body == """{"ok":true}"""       # decoded
    check res.data["ok"].getBool()
    check not res.headers.contains("content-encoding")  # header dropped
    joinThread(th)

  test "the client should transparently decompress a brotli response body":
    var port = 0
    let br = hexToBytes("0f05807b226f6b223a747275657d03")   # brotli of {"ok":true}
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n" &
                  "Content-Length: " & $br.len & "\r\nConnection: close\r\n\r\n" & br
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.body == """{"ok":true}"""
    joinThread(th)

  test "the client should transparently decompress a zstd response body":
    var port = 0
    let zst = hexToBytes("28b52ffd04585900007b226f6b223a747275657d6abe13c7")  # zstd
    let payload = "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n" &
                  "Content-Length: " & $zst.len & "\r\nConnection: close\r\n\r\n" & zst
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.body == """{"ok":true}"""
    joinThread(th)

  test "the client should raise HttpError when the response is non-2xx":
    var port = 0
    let payload = "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: close\r\n\r\nno!"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    let api = newNavi()
    var raised = false
    try:
      discard api.get("http://127.0.0.1:" & $port & "/")
    except HttpError as e:
      raised = true
      check e.response.status == 404
      check e.response.body == "no!"
    check raised
    joinThread(th)

  test "the client should return the non-2xx response when throwHttpErrors is false":
    var port = 0
    let payload = "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: close\r\n\r\nno!"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.throwHttpErrors = false
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.status == 404
    check res.body == "no!"
    joinThread(th)

  test "the client should follow a 302 redirect to the final response":
    var port = 0
    var th: Thread[ServerCtx]
    startRedirect(th, port)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/start")
    check res.status == 200
    check res.body == "arrived"
    joinThread(th)

  test "the client should not follow and should surface the 3xx when maxRedirects is 0":
    var port = 0
    let payload = "HTTP/1.1 302 Found\r\nLocation: /final\r\n" &
                  "Content-Length: 0\r\nConnection: close\r\n\r\n"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.maxRedirects = 0
    cfg.throwHttpErrors = false
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:" & $port & "/start")
    check res.status == 302
    check res.headers.get("location") == "/final"
    joinThread(th)

  test "post should encode the body and set content-type when json is given":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let api = newNavi()
    let res = api.post("http://127.0.0.1:" & $port & "/", body = %*{"a": 1})
    check res.body == """{"a":1}"""
    check res.headers.get("x-echo-content-type") == "application/json"
    joinThread(th)

  test "post should url-encode the body and set content-type when form is given":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let api = newNavi()
    let res = api.post("http://127.0.0.1:" & $port & "/",
                       form = @[("a", "1"), ("b", "two words")])
    check res.body == "a=1&b=two+words"
    check res.headers.get("x-echo-content-type") == "application/x-www-form-urlencoded"
    joinThread(th)

  test "post should build a multipart/form-data body when multipart is given":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let api = newNavi()
    let res = api.post("http://127.0.0.1:" & $port & "/", body = @[
      field("title", "hello"),
      filePart("file", "a.txt", "file body", "text/plain")])
    let ct = res.headers.get("x-echo-content-type")
    check ct.startsWith("multipart/form-data; boundary=----naviFormBoundary")
    let boundary = ct.split("boundary=")[1]
    check res.body == "--" & boundary & "\r\n" &
      "Content-Disposition: form-data; name=\"title\"\r\n\r\n" &
      "hello\r\n" &
      "--" & boundary & "\r\n" &
      "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n" &
      "Content-Type: text/plain\r\n\r\n" &
      "file body\r\n" &
      "--" & boundary & "--\r\n"
    joinThread(th)

  test "a closure-iterator body should stream and reassemble, skipping empty yields":
    var port = 0
    var th: Thread[ServerCtx]
    startUploadEcho(th, port)

    let api = newNavi()
    let parts = @["hello ", "", "streaming ", "world"]
    let it = iterator (): string {.closure.} =
      for p in parts: yield p
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/", body = it)
    check res.status == 200
    check res.body == "hello streaming world"
    joinThread(th)

  test "an object body should be serialized as JSON with an application/json type":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let api = newNavi()
    let res = api.post("http://127.0.0.1:" & $port & "/",
                       body = (name: "ada", age: 36))
    check res.body == """{"name":"ada","age":36}"""
    check res.headers.get("x-echo-content-type") == "application/json"
    joinThread(th)

  test "a seq body should be serialized as JSON with an application/json type":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let api = newNavi()
    let res = api.post("http://127.0.0.1:" & $port & "/", body = @[1, 2, 3])
    check res.body == "[1,2,3]"
    check res.headers.get("x-echo-content-type") == "application/json"
    joinThread(th)

  test "a typed body should win over form on the wire":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let api = newNavi()
    let res = api.post("http://127.0.0.1:" & $port & "/",
                       body = %*{"a": 1}, form = @[("b", "2")])
    check res.body == """{"a":1}"""
    check res.headers.get("x-echo-content-type") == "application/json"
    joinThread(th)

  test "bearerAuth should set the Authorization header":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    var cfg = initNaviConfig()
    cfg.auth = bearerAuth("secret-token")
    let api = newNavi(cfg)
    let res = api.post("http://127.0.0.1:" & $port & "/", body = "x")
    check res.headers.get("x-echo-authorization") == "Bearer secret-token"
    joinThread(th)

  test "basicAuth should base64-encode credentials":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    var cfg = initNaviConfig()
    cfg.auth = basicAuth("user", "pass")
    let api = newNavi(cfg)
    let res = api.post("http://127.0.0.1:" & $port & "/", body = "x")
    check res.headers.get("x-echo-authorization") == "Basic dXNlcjpwYXNz"
    joinThread(th)

  test "the client should retry a 503 and then succeed":
    var port = 0
    var th: Thread[ServerCtx]
    startRetry(th, port, failures = 1)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    check res.body == "recovered"
    joinThread(th)

  test "the client should return the failing response without retrying when retry limit is 0":
    var port = 0
    let payload = "HTTP/1.1 503 Service Unavailable\r\n" &
                  "Content-Length: 0\r\nConnection: close\r\n\r\n"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.retry.limit = 0
    cfg.throwHttpErrors = false
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.status == 503
    joinThread(th)

  test "the client should time out when the response is stalled":
    var port = 0
    var th: Thread[ServerCtx]
    startHang(th, port)  # accepts, reads the request, never replies

    var cfg = initNaviConfig()
    cfg.timeouts.total = 200
    cfg.retry.limit = 0
    let api = newNavi(cfg)
    var raised = false
    try:
      discard api.get("http://127.0.0.1:" & $port & "/")
    except response.TimeoutError:   # qualified: std/net also defines TimeoutError
      raised = true
    check raised
    joinThread(th)

  test "parallel should time out when the response is stalled":
    var port = 0
    var th: Thread[ServerCtx]
    startHang(th, port)

    var cfg = initNaviConfig()
    cfg.timeouts.total = 200
    let api = newNavi(cfg)
    var raised = false
    try:
      discard api.parallel(@["http://127.0.0.1:" & $port & "/"])
    except response.TimeoutError:
      raised = true
    check raised
    joinThread(th)

  test "middleware should modify the request and observe the response":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let observed = new(int)
    var cfg = initNaviConfig()
    cfg.middleware = @[authMw("Wrapped", observed)]   # captured header + observer cell
    let api = newNavi(cfg)
    let res = api.post("http://127.0.0.1:" & $port & "/", body = "x")
    check res.headers.get("x-echo-authorization") == "Wrapped"
    check observed[] == 200
    joinThread(th)

  test "middleware should short-circuit without sending a request":
    # No server here: if the request were dialed it would fail to connect, so a
    # 299 proves `ctx.next()` was never called.
    var cfg = initNaviConfig()
    cfg.middleware = @[cannedMw(299, "from middleware")]
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:1/")
    check res.status == 299
    check res.body == "from middleware"

  test "the client should store a Set-Cookie and replay it on the next request":
    var port = 0
    var th: Thread[ServerCtx]
    startCookies(th, port)

    let api = newNavi()
    discard api.get("http://127.0.0.1:" & $port & "/")       # receives Set-Cookie
    let res = api.get("http://127.0.0.1:" & $port & "/page")  # should send Cookie
    check res.body == "sid=abc123"
    joinThread(th)

  test "the client should route an http request through a proxy with an absolute-URI":
    var port = 0
    var th: Thread[ServerCtx]
    startProxy(th, port)

    var cfg = initNaviConfig()
    cfg.proxy = "http://127.0.0.1:" & $port
    let api = newNavi(cfg)
    let res = api.get("http://example.test/path?q=1")
    check res.status == 200
    check res.body == "http://example.test/path?q=1"  # proxy saw the absolute URI
    joinThread(th)

  test "parallel should fetch multiple same-origin URLs over one connection":
    var port = 0
    var accepts = 0
    var th: Thread[KeepAliveCtx]
    startKeepAlive(th, port, requests = 3, accepts = addr accepts)

    let api = newNavi()
    let base = "http://127.0.0.1:" & $port
    let res = api.parallel(@[base & "/a", base & "/b", base & "/c"])
    check res.len == 3
    check res[0].status == 200
    check res[0].body == "n=0"
    check res[1].body == "n=1"
    check res[2].body == "n=2"
    joinThread(th)
    check accepts == 1  # all three reused the one connection

  test "options should send an OPTIONS request":
    var port = 0
    var th: Thread[ServerCtx]
    startBodyEcho(th, port)

    let api = newNavi()
    let res = api.options("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    check res.headers.get("x-echo-method") == "OPTIONS"
    joinThread(th)

  test "extend should layer headers and prefixUrl":
    var bcfg = initNaviConfig()
    bcfg.headers = initHeaders({"x-base": "1"})
    let base = newNavi(bcfg)
    var ovr = initNaviConfig()
    ovr.prefixUrl = "http://api.test"
    let child = base.extend(ovr)
    check child.config.prefixUrl == "http://api.test"
    check child.config.headers.get("x-base") == "1"

  test "params should append an encoded query string to the target when given a map-like @{}":
    var port = 0
    var th: Thread[ServerCtx]
    startEchoLine(th, port)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/search",
                      params = @{"q": "test", "n": "2"})
    check res.status == 200
    check res.body == "GET /search?q=test&n=2 HTTP/1.1"
    joinThread(th)

  test "params should accept an OrderedTable and preserve order":
    var port = 0
    var th: Thread[ServerCtx]
    startEchoLine(th, port)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/search",
                      params = {"q": "test", "n": "2"}.toOrderedTable)
    check res.status == 200
    check res.body == "GET /search?q=test&n=2 HTTP/1.1"
    joinThread(th)

  test "maxResponseBytes should reject an oversized buffered body":
    var port = 0
    let payload = "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n" &
                  "Connection: close\r\n\r\n" & repeat('x', 50)
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.maxResponseBytes = 10
    let api = newNavi(cfg)
    var msg = ""
    try:
      discard api.get("http://127.0.0.1:" & $port & "/")
    except ResponseTooLargeError as e: msg = e.msg
    check "maxResponseBytes" in msg
    joinThread(th)

  test "maxResponseBytes should allow a body within the limit":
    var port = 0
    let payload = "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n" &
                  "Connection: close\r\n\r\n" & repeat('x', 50)
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.maxResponseBytes = 100
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.body.len == 50
    joinThread(th)

  test "maxResponseBytes should cap a streamed body incrementally":
    var port = 0
    let payload = "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n" &
                  "Connection: close\r\n\r\n" & repeat('y', 50)
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.maxResponseBytes = 10
    let api = newNavi(cfg)
    var msg = ""
    try:
      let res = api.stream.get("http://127.0.0.1:" & $port & "/")
      res.each(chunk): discard          # cap is enforced during the drain
    except ResponseTooLargeError as e: msg = e.msg
    check "maxResponseBytes" in msg
    joinThread(th)

  test "retry statuses should be configurable so an ineligible status is not retried":
    var port = 0
    let payload = "HTTP/1.1 503 Service Unavailable\r\n" &
                  "Content-Length: 0\r\nConnection: close\r\n\r\n"
    var th: Thread[ServerCtx]
    startRaw(th, port, payload)

    var cfg = initNaviConfig()
    cfg.retry.statuses = @[500]     # 503 no longer eligible, so no retry
    cfg.throwHttpErrors = false
    let api = newNavi(cfg)
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.status == 503
    joinThread(th)

  test "the client should abort before dispatch when the cancel token is cancelled":
    let api = newNavi()
    let tok = newCancelToken()
    tok.cancel()
    var msg = ""
    try:
      discard api.get("http://127.0.0.1:1/", cancel = tok)
    except RequestCancelledError as e: msg = e.msg
    check "cancelled" in msg

  test "the client should leave the request unaffected when the cancel token is un-cancelled":
    var port = 0
    var th: Thread[ServerCtx]
    startServer(th, port)

    let api = newNavi()
    let res = api.get("http://127.0.0.1:" & $port & "/", cancel = newCancelToken())
    check res.status == 200
    joinThread(th)

suite "TLS session resumption config":
  test "resumeSessions should be on by default and allocate a per-client session cache":
    check initNaviConfig().tls.resumeSessions
    let api = newNavi()
    when defined(ssl):
      check not api.config.tls.sessionCache.isNil
    else:
      check api.config.tls.sessionCache.isNil   # no OpenSSL, no cache

  test "the client should leave no session cache when resumeSessions is false":
    var cfg = initNaviConfig()
    cfg.tls.resumeSessions = false
    let api = newNavi(cfg)
    check api.config.tls.sessionCache.isNil

  test "extend should give the derived client its own cache":
    let parent = newNavi()
    let child = parent.extend(initNaviConfig())
    when defined(ssl):
      check not child.config.tls.sessionCache.isNil
      check not (child.config.tls.sessionCache == parent.config.tls.sessionCache)

suite "per-phase timeouts":
  test "timeout resolvers should read the per-phase struct":
    var cfg = initNaviConfig()
    check (cfg.connectMs, cfg.readMs, cfg.totalMs) == (0, 0, 0)
    cfg.timeouts = Timeouts(connect: 100, read: 200, total: 300)
    check (cfg.connectMs, cfg.readMs, cfg.totalMs) == (100, 200, 300)

  test "the read timeout should fire when the response is stalled":
    var port = 0
    var th: Thread[ServerCtx]
    startHang(th, port)
    var cfg = initNaviConfig()
    cfg.timeouts.read = 200
    cfg.retry.limit = 0
    let api = newNavi(cfg)
    var raised = false
    try: discard api.get("http://127.0.0.1:" & $port & "/")
    except response.TimeoutError: raised = true
    check raised
    joinThread(th)

  test "the total timeout should fire when the response is stalled":
    var port = 0
    var th: Thread[ServerCtx]
    startHang(th, port)
    var cfg = initNaviConfig()
    cfg.timeouts.total = 200
    cfg.retry.limit = 0
    let api = newNavi(cfg)
    var raised = false
    try: discard api.get("http://127.0.0.1:" & $port & "/")
    except response.TimeoutError: raised = true
    check raised
    joinThread(th)

suite "TLS peer verification defaults":
  # The zero value of TlsConfig has to be the secure one: a bare TlsConfig() and
  # the TlsConfig(caFile: ...) construction idiom must both authenticate the peer.
  test "every way of building a TlsConfig should verify the peer":
    check TlsConfig().wantsVerify
    check not TlsConfig().insecureSkipVerify
    let custom = TlsConfig(caFile: "corp-ca.pem")
    check custom.wantsVerify
    check custom.caFile == "corp-ca.pem"
    check defaultTls().wantsVerify
    check initNaviConfig().tls.wantsVerify

  test "the verify accessor should round-trip through insecureSkipVerify":
    var tls = TlsConfig()
    check tls.verify
    tls.verify = false
    check tls.insecureSkipVerify
    check not tls.verify
    check not tls.wantsVerify
    tls.verify = true
    check not tls.insecureSkipVerify
    check tls.verify
    check tls.wantsVerify
    var cfg = initNaviConfig()
    cfg.tls.insecureSkipVerify = true
    check not cfg.tls.verify

suite "empty-host identity guard (#435)":
  # verifyPeer used to downgrade to chain-only verification when `host` was "":
  # no SNI, no X509_check_host / X509_check_ip_asc, so any certificate chaining to
  # a trusted CA was accepted for whatever answered on the socket. The guard is
  # pure logic that runs before any OpenSSL call (in `newClientSsl` before
  # the handshake, and again in `verifyPeer` after it), so it is unit-testable
  # here without a live TLS peer.
  test "verification on with no host should fail closed":
    expect ValueError:
      requireVerifiableHost("", true)

  test "the failure should say there is no hostname to verify against":
    var msg = ""
    try: requireVerifiableHost("", true)
    except ValueError as e: msg = e.msg
    check "no hostname to verify against" in msg

  test "a host with verification on should pass the guard":
    requireVerifiableHost("x.test", true)
    requireVerifiableHost("::1", true)
    check true                            # neither call raised

  test "insecureSkipVerify should stay an explicit opt-out":
    # With verification off there is no identity to check, so an empty host (the
    # Unix-socket and raw-fd test paths) stays legal.
    requireVerifiableHost("", TlsConfig(insecureSkipVerify: true).wantsVerify)
    check true

suite "TLS version pinning config":
  test "tls minVersion and maxVersion should default to tlsDefault and be settable":
    var cfg = initNaviConfig()
    check cfg.tls.minVersion == tlsDefault
    check cfg.tls.maxVersion == tlsDefault
    cfg.tls.minVersion = tls12
    cfg.tls.maxVersion = tls13
    check cfg.tls.minVersion == tls12
    check cfg.tls.maxVersion == tls13

suite "TLS cipher selection config":
  test "ciphers and cipherSuites should default empty and be settable":
    var cfg = initNaviConfig()
    check cfg.tls.ciphers == "" and cfg.tls.cipherSuites == ""
    cfg.tls.ciphers = "ECDHE-RSA-AES128-GCM-SHA256"
    cfg.tls.cipherSuites = "TLS_AES_128_GCM_SHA256"
    check cfg.tls.ciphers == "ECDHE-RSA-AES128-GCM-SHA256"
    check cfg.tls.cipherSuites == "TLS_AES_128_GCM_SHA256"

  # A value with no valid cipher must fail loudly at context build (before any
  # socket work), never be silently ignored. newTlsContext runs before the dial,
  # so an unreachable URL never gets connected to.
  when defined(ssl):
    test "ciphers should raise rather than be ignored when the value is unusable":
      var cfg = initNaviConfig()
      cfg.tls.verify = false
      cfg.retry.limit = 0
      cfg.tls.ciphers = "NOT-A-REAL-CIPHER"
      let api = newNavi(cfg)
      var msg = ""
      try:
        discard api.get("https://127.0.0.1:1/")
      except ValueError as e: msg = e.msg
      check "no usable cipher" in msg
      api.close()

    test "cipherSuites should raise rather than be ignored when the value is unusable":
      var cfg = initNaviConfig()
      cfg.tls.verify = false
      cfg.retry.limit = 0
      cfg.tls.cipherSuites = "NOT-A-REAL-SUITE"
      let api = newNavi(cfg)
      var msg = ""
      try:
        discard api.get("https://127.0.0.1:1/")
      except ValueError as e: msg = e.msg
      check "ciphersuite" in msg   # OpenSSL: "no usable ciphersuite"; LibreSSL: "does not support ... ciphersuites"
      api.close()

suite "request header injection (CRLF)":
  test "a header value containing CRLF is rejected before any dispatch":
    let api = newNavi()
    var raised = false
    try:
      # If the guard works this raises ValueError before opening a socket; if it
      # did not, the request would attempt to connect and fail differently.
      discard api.get("http://127.0.0.1:9/",
                      headers = initHeaders({"x-evil": "a\r\nInjected: 1"}))
    except ValueError:
      raised = true
    except CatchableError:
      discard
    check raised
    api.close()

  test "a header name containing a newline is rejected":
    let api = newNavi()
    var raised = false
    try:
      discard api.get("http://127.0.0.1:9/",
                      headers = initHeaders({"x\r\nSmuggled": "1"}))
    except ValueError:
      raised = true
    except CatchableError:
      discard
    check raised
    api.close()

suite "streamed request body is not retried":
  test "a bodyStream PUT is not retried on 503 (non-rewindable body)":
    # startRetry answers one 503 then 200. A buffered idempotent request would be
    # retried and see 200; a streamed body can't be rewound, so it must not retry
    # and the 503 is returned as-is.
    var port = 0
    var th: Thread[ServerCtx]
    startRetry(th, port, failures = 1)

    var cfg = initNaviConfig()
    cfg.throwHttpErrors = false
    let api = newNavi(cfg)
    var sent = false
    let producer: BodyProducer = proc(): string =
      if sent: "" else: (sent = true; "streamed-body")
    let res = api.request(PUT, "http://127.0.0.1:" & $port & "/",
                          body = producer)
    check res.status == 503        # not retried
    joinThread(th)

  test "the sync backend rejects an async body producer at compile time":
    # The sync backend has no event loop to await a producer. An async producer
    # (proc(): Future[string]) matches no `toBody` overload -- it is a proc, so it is
    # excluded from the catch-all `toBody[T: not proc]`, and its return type is not the
    # sync `BodyProducer`'s (proc(): string) -- so passing one to the sync
    # `request`/`put` is a hard compile error, not a silent JSON serialization.
    let api = newNavi()
    proc asyncProducer(): Future[string] = discard   # the exact async producer shape
    check not compiles(api.put("http://127.0.0.1/", body = asyncProducer))
    check not compiles(api.request(PUT, "http://127.0.0.1/", body = asyncProducer))

suite "buffered h1 send framing":
  test "a small buffered body packed with the head must be sent exactly once (#244)":
    # `h1SendHead` packs a body up to h1CoalesceSize into the head write and
    # `h1SendBody` then skips it; both ask the same `h1PacksBody`, so they cannot
    # disagree. If they did, the surplus (or missing) bytes would leave the SECOND
    # request on this pooled connection starting mid-body, which the server reports as
    # `desynced`. The second body is deliberately over the cap, so the two-write branch
    # is covered too.
    var port = 0
    var accepts = 0
    var desynced = false
    var th: Thread[BodyEchoKaCtx]
    startBodyEchoKeepAlive(th, port, requests = 2, addr accepts, addr desynced)

    let api = newNavi()
    let key = "http://127.0.0.1:" & $port
    let small = api.post(key & "/", body = "small")
    check small.status == 200
    check small.body == "small"              # packed into the head write, sent once
    check api.pool.idleCount(key) == 1

    let big = "z".repeat(h1CoalesceSize + 1)  # over the cap: head and body are two writes
    let large = api.post(key & "/", body = big)
    check large.status == 200
    check large.body == big                   # a duplicated first body would land here
    joinThread(th)
    check accepts == 1                        # both requests used the one connection
    check not desynced                        # every head began on a request line

suite "sync Expect: 100-continue gate (#392)":
  test "an expect-gated upload should wait for the 100 and then send the body":
    var port = 0
    var sawExpect = false
    var bodyLen = 0
    var th: Thread[ExpectCtx]
    startExpect(th, port, emSend100, addr sawExpect, addr bodyLen)

    let api = newNavi()
    api.config.expectContinueMs = 2000
    let key = "http://127.0.0.1:" & $port
    let parts = @["hello ", "expect ", "world"]
    var i = 0
    let res = api.request(POST, key & "/",
      body = BodyProducer(proc(): string =
        if i < parts.len:
          result = parts[i]
          inc i))
    check res.status == 200
    check res.body == "hello expect world"
    joinThread(th)
    check sawExpect                       # the header went out on the head
    check bodyLen == "hello expect world".len
    check api.pool.idleCount(key) == 1    # a completed gate leaves the conn reusable

  test "a final status before the body should withhold it and never pull the producer":
    var port = 0
    var sawExpect = false
    var bodyLen = -1
    var th: Thread[ExpectCtx]
    startExpect(th, port, emReject, addr sawExpect, addr bodyLen)

    let api = newNavi()
    api.config.expectContinueMs = 2000
    api.config.throwHttpErrors = false    # surface the 413 as a response
    let key = "http://127.0.0.1:" & $port
    var pulls = 0
    let res = api.request(POST, key & "/",
      body = BodyProducer(proc(): string =
        inc pulls
        "never sent"))
    check res.status == 413
    check res.body == "too large"
    joinThread(th)
    check sawExpect
    check pulls == 0                      # the producer was never touched
    check bodyLen == 0
    # The peer may still be waiting for the body it refused, so the connection must
    # not be pooled: the next request on it would be read as that missing body.
    check api.pool.idleCount(key) == 0

  test "a silent server should get the body once expectContinueMs lapses":
    var port = 0
    var sawExpect = false
    var bodyLen = 0
    var th: Thread[ExpectCtx]
    startExpect(th, port, emIgnore, addr sawExpect, addr bodyLen)

    let api = newNavi()
    api.config.expectContinueMs = 150     # the server never answers the expectation
    let key = "http://127.0.0.1:" & $port
    var sent = false
    let res = api.request(POST, key & "/",
      body = BodyProducer(proc(): string =
        if sent: return ""
        sent = true
        "sent anyway"))
    check res.status == 200               # RFC 9110 10.1.1: send the body regardless
    check res.body == "sent anyway"
    joinThread(th)
    check sawExpect
    check bodyLen == "sent anyway".len

  test "a 100 arriving after the gate expired should be discarded, not read as final":
    var port = 0
    var bodyLen = 0
    var th: Thread[ExpectCtx]
    startExpect(th, port, emLate100, nil, addr bodyLen)

    let api = newNavi()
    api.config.expectContinueMs = 100     # the 100 lands only once the body starts
    let key = "http://127.0.0.1:" & $port
    var sent = false
    let res = api.request(POST, key & "/",
      body = BodyProducer(proc(): string =
        if sent: return ""
        sent = true
        "late continue"))
    check res.status == 200               # the interim did not become the final status
    check res.body == "late continue"
    joinThread(th)
    check bodyLen == "late continue".len

  test "the gate must not outlive the total deadline (#392)":
    # `expectContinueMs` is the caller's bound on the wait, never a licence to run past
    # the request's own deadline: against a server that answers neither the expectation
    # nor anything else, the total deadline must fire at ~300 ms, not at 5 s.
    var port = 0
    var th: Thread[ExpectCtx]
    startExpect(th, port, emIgnore)

    let api = newNavi()
    api.config.expectContinueMs = 5000          # far longer than the deadline below
    api.config.timeouts.total = 300
    var sent = false
    let t0 = getMonoTime()
    var raised = false
    try:
      discard api.request(POST, "http://127.0.0.1:" & $port & "/",
        body = BodyProducer(proc(): string =
          if sent: return ""
          sent = true
          "held back"))
    except response.TimeoutError:
      raised = true
    let elapsed = (getMonoTime() - t0).inMilliseconds
    check raised
    check elapsed >= 250                        # it really did wait out the deadline
    check elapsed < 3000                        # but nothing like the 5 s gate
    joinThread(th)

  test "a caller's foreign Expect value should send the body without waiting (#392)":
    # navi waits only for the expectation it asked for. An `Expect` the caller set to
    # something else is their extension: no server answers it with a 100, so arming the
    # gate would stall the upload for the whole budget before the body went out.
    var port = 0
    var sawExpect = true                  # the peer looks for 100-continue specifically
    var bodyLen = 0
    var th: Thread[ExpectCtx]
    startExpect(th, port, emIgnore, addr sawExpect, addr bodyLen)

    let api = newNavi()
    api.config.expectContinueMs = 5000    # a gate here would stall the test for 5 s
    api.config.headers["Expect"] = "some-extension"
    let t0 = getMonoTime()
    var sent = false
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/",
      body = BodyProducer(proc(): string =
        if sent: return ""
        sent = true
        "straight out"))
    let elapsed = (getMonoTime() - t0).inMilliseconds
    check res.status == 200
    check res.body == "straight out"
    joinThread(th)
    check not sawExpect                   # the caller's value went out, not 100-continue
    check bodyLen == "straight out".len
    check elapsed < 2000                  # nothing waited on the foreign expectation

  test "a caller's own Expect: 100-continue should still be gated, and sent once (#392)":
    var port = 0
    var sawExpect = false
    var bodyLen = 0
    var th: Thread[ExpectCtx]
    startExpect(th, port, emSend100, addr sawExpect, addr bodyLen)

    let api = newNavi()
    api.config.expectContinueMs = 2000
    api.config.headers["Expect"] = "100-continue"   # the caller set it themselves
    let res = api.request(POST, "http://127.0.0.1:" & $port & "/",
      body = "own header")
    check res.status == 200
    check res.body == "own header"
    joinThread(th)
    check sawExpect
    check bodyLen == "own header".len

  test "a bodyless request should never carry the Expect header":
    var port = 0
    var sawExpect = true                  # must be cleared by the server
    var th: Thread[ExpectCtx]
    startExpect(th, port, emIgnore, addr sawExpect)

    let api = newNavi()
    api.config.expectContinueMs = 2000    # long: a gate here would hang the test
    let res = api.get("http://127.0.0.1:" & $port & "/")
    check res.status == 200
    joinThread(th)
    check not sawExpect

  test "expectContinueMs = 0 should send no Expect header at all":
    var port = 0
    var sawExpect = true
    var bodyLen = 0
    var th: Thread[ExpectCtx]
    startExpect(th, port, emIgnore, addr sawExpect, addr bodyLen)

    let api = newNavi()                   # default config: the gate is off
    let res = api.post("http://127.0.0.1:" & $port & "/", body = "plain")
    check res.status == 200
    check res.body == "plain"
    joinThread(th)
    check not sawExpect
    check bodyLen == "plain".len

suite "public surface":
  test "what only the engine and the backends use should not be exported":
    check not declared(validateField)
    check not declared(parseStatusLine)
    check not declared(addFieldLine)
    check not declared(wireCap)
    check not declared(connectionFields)
    check not declared(contentLength)
    check not declared(setOnExpiry)
    check not declared(expireAttempt)
    check not declared(armExpiry)
    var req: Request
    check not compiles(req.onExpiry)
