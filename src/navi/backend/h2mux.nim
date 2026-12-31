## HTTP/2 connection multiplexer, asyncdispatch backend. The mux is the shared
## `h2mux_common.nim` include; only what the async runtimes do not have in common is
## written per backend. See `h2mux_common.nim` for the design.

import std/[asyncdispatch, deques, monotimes, sequtils, tables]
from std/times import inMilliseconds
import ../proto/h2/conn
export conn.H2Response
import ./fairness                # sliceRestart after a real park (#462)
from ../proto/h2/frame import encodePing   # keepalive PING (a non-stream control frame)
from ../core/headers import contentEncoding
import ../core/response          # for ResponseTooLargeError
import ../core/request           # for BodyProducer
import ./lifetime                # closedError
from ./timing import deadlineAfter, handoutMs, remainingMs
from ../core/sinkgate import maxDiscardBytes, discardMs
from ./unsent import QuietStep, quietInterval
import ../core/cancel            # for giving a request up
import ../core/decompress        # for streaming response decompression
import ./asyncdispatch as be     # for Conn / BodySink
import ./api as beapi            # naviReadBufSize (the mux turn budget)

proc yieldTurn(): Future[void] =
  ## Give the event loop one turn unconditionally (the mux's turn budget, issue
  ## #461: the reader and the body puller each yield once per `muxTurnBudget` bytes
  ## moved without parking). The transport's own time slice (`fairness`, #462) is not
  ## enough on its own: it yields per 2000 us, and an upload next to a download needs
  ## a loop turn per peer window, so the turn rate has to follow the bytes read.
  ## A zero-delay timer, not `callSoon`: asyncdispatch runs callbacks queued while
  ## it drains its callback list in that same drain, so a `callSoon` yield would
  ## never let the selector run. A due timer completes on the next `poll`, after its
  ## I/O pass.
  sleepAsync(0)

template detach(task: Future[void]) =
  ## Leave `task` to itself. It has to handle its errors.
  try: asyncCheck task
  except Exception: discard

proc settles(fut: Future[void], ms: int): Future[bool] = be.withinMs(fut, ms)
  ## Whether `fut` finishes within `ms`. It is left running if not.

template outlasting(fut: Future[void]): Future[void] = fut
  ## `fut`, which goes on if the one who waits for it is cancelled. The chronos twin has
  ## something to do for that.

proc firstOf(ms: int, fut: Future[void]): Future[void] =
  ## The next tick of a loop, `ms` from now, or the end of `fut`.
  ##
  ## `or`, deliberately not the backend's `withinMs` (issue #468). `or` installs
  ## each side with `callback=`, which REPLACES that future's callback list, so
  ## however long the loop runs, `fut` (`readerDone`, which lives as long as
  ## the connection) carries exactly one tick callback; `withinMs` appends, so
  ## it would leave one spent callback on it per tick, forever. The
  ## timer a tick loses is only one keepalive interval long and holds nothing
  ## but the tick, so there is no retention to slice away either. `close`
  ## depends on the replacing `callback=` not firing again: it clears
  ## `mux.alive` BEFORE it parks on `readerDone` (no await in between), so
  ## a tick that wakes after that ends the loop instead of
  ## re-arming the `or` and clearing the continuation `close` just appended.
  sleepAsync(ms) or fut

proc readInGrace(conn: be.Conn, read: Future[string], ms: int): Future[bool] {.async.} =
  ## Whether `read` finishes within `ms`. If not, the connection is over.
  ##
  ## `withinMs`, not `withTimeout` (issue #468): `withTimeout` does unlink the
  ## loser (Nim 2.2.10 clears whichever side lost), but its single timer entry
  ## would still sit in the dispatcher's timer heap for the whole 30 s grace
  ## after the read won it, once per read on every GOAWAY'd connection.
  ## `withinMs` arms the grace in one-second slices, so a spent one is reclaimed
  ## within a second of the read landing.
  result = await be.withinMs(read, ms)
  if not result:
    # asyncdispatch cannot cancel `read`, so it is still parked on the fd. Closing the
    # transport under it crashes. EOF it and drain it first, so the fd is closed with no
    # read pending (issue #267).
    be.shutdownConn(conn)
    try: discard await read
    except CatchableError: discard

template hangUp(mux: untyped) =
  ## End the reader's parked read. It then closes the transport: closing it under the read
  ## would leave that suspended on a dead fd, which crashes at teardown.
  be.shutdownConn(mux.transport)

template onPulled(pull: Future[string], then: untyped) =
  ## Run `then` when a producer's pending chunk is there.
  pull.addCallback(proc() {.gcsafe.} = then)

proc dropPull(pull: Future[string]) = discard
  ## asyncdispatch cannot cancel: the chunk is ignored when it arrives.

include ./h2mux_common
