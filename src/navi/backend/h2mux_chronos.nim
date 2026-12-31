## HTTP/2 connection multiplexer, chronos backend. The mux is the shared
## `h2mux_common.nim` include; only what the async runtimes do not have in common is
## written per backend. See `h2mux_common.nim` for the design.

import std/[deques, monotimes, sequtils, tables]
from std/strutils import find
from std/times import inMilliseconds
import pkg/chronos
import ../proto/h2/conn
export conn.H2Response
import ./fairness                # sliceRestart after a real park (#462)
from ../proto/h2/frame import encodePing   # keepalive PING (a non-stream control frame)
from ../core/headers import contentEncoding
import ../core/response          # for ResponseTooLargeError
import ../core/request           # for BodyProducer
import ./lifetime                # closedError
from ./timing import deadlineAfter, handoutMs, readTimeoutMsg, remainingMs, writeTimeoutMsg
from ../core/sinkgate import maxDiscardBytes, discardMs
from ./unsent import QuietStep, quietInterval, renew, waitMs
import ../core/[cancel, helddefect]   # for giving a request up
import ../core/decompress        # for streaming response decompression
import ./chronos as be           # for Conn / BodySink
from ./chronos_timers import withinMs
import ./api as beapi            # naviReadBufSize (the mux turn budget)

proc yieldTurn(): Future[void] {.async: (raw: true, raises: [CancelledError]).} =
  ## Give the event loop one turn unconditionally (the mux's turn budget, issue
  ## #461: the reader and the body puller each yield once per `muxTurnBudget` bytes
  ## moved without parking). The transport's own time slice (`fairness`, #462) is not
  ## enough on its own: it yields per 2000 us, and an upload next to a download needs
  ## a loop turn per peer window, so the turn rate has to follow the bytes read.
  ## A zero-delay timer, not `stepsAsync`: chronos leaves tick callbacks out of the
  ## poll timeout, so a `stepsAsync(1)` yield on an otherwise idle loop parks in the
  ## selector until unrelated I/O arrives. A due timer forces a zero timeout and
  ## completes on the next `poll`, after its I/O pass.
  sleepAsync(ZeroDuration)

template detach(task: untyped) = asyncSpawn task
  ## Leave `task` to itself. It has to handle its errors.

proc settles(fut: Future[void], ms: int): Future[bool] =
  ## Whether `fut` finishes within `ms`. It is left running if not.
  withinMs(fut, ms)

template outlasting(fut: Future[void]): untyped = fut.join()
  ## `fut`, which goes on if the one who waits for it is cancelled.

proc firstOf(ms: int, fut: Future[void]) {.async.} =
  ## The next tick of a loop, `ms` from now, or the end of `fut`.
  let timer = sleepAsync(ms.milliseconds)
  discard await race(timer, fut)
  if not timer.finished: await timer.cancelAndWait()

proc lands(read: Future[string], ms: int): Future[bool] = withinMs(read, ms)
  ## Whether `read` finishes within `ms`. It is left running if not.

proc dropRead(conn: be.Conn, read: Future[string]): Future[void] = read.cancelAndWait()
  ## Give up a pending read; the connection is over.

template hangUp(mux: untyped) =
  ## End the reader's parked read by closing the transport, which sends what is still
  ## buffered. The read is not cancelled: that leaks its future and buffers.
  discard mux.closeTransport()

template onPulled(pull: Future[string], then: untyped) =
  ## Run `then` when a producer's pending chunk is there.
  pull.addCallback(proc(_: pointer) {.gcsafe, raises: [].} = then)

proc dropPull(pull: Future[string]) = pull.cancelSoon()
  ## Cancel a producer's pending chunk, which nobody wants any more.

include ./h2mux_common
