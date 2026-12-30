## Shared connection-level timeout arithmetic, so the precedence rule, the
## remaining-deadline math, and the timeout error wording are defined once and
## can never drift between the sync, asyncdispatch, chronos, and quic backends.
##
## Cycle-free: it depends only on the standard library, so every backend can
## import it alongside its transport code. Callers raise navi's `TimeoutError`
## (from `core/response`) with the messages built here.

import std/[times, monotimes]

proc establishMs*(connectMs, fallbackMs: int, defaultMs = 0): int =
  ## The establishment budget for a connect: the smaller of `connectMs` and `fallbackMs`
  ## (a total deadline), of those that are set, else `defaultMs` (a backend-specific
  ## floor, e.g. quic's 30s handshake default; 0 = no floor, meaning unbounded).
  if connectMs > 0 and fallbackMs > 0: min(connectMs, fallbackMs)
  elif connectMs > 0: connectMs
  elif fallbackMs > 0: fallbackMs
  else: defaultMs

const maxBudgetMs* = high(int32).int
  ## The longest budget worth telling apart from "no limit": about 24 days.

proc budgetMs*(ms: int): int =
  ## A configured limit as one to compute with, 0 .. `maxBudgetMs`. One near `high(int)`
  ## or `low(int)` would otherwise overflow the clock arithmetic, which is a Defect.
  clamp(ms, 0, maxBudgetMs)

const naviTimerSliceMs* = 1000
  ## The longest timer that a bounded wait of an async client sets. Neither event loop can
  ## drop a timer before it is due, so a longer limit is waited for in slices of this.

const handoutMs* = 5000
  ## What an async client allows whoever is given a shared connection to start the request,
  ## before `idleConnTimeout` counts: on a busy event loop that takes a few turns.

proc deadlineAfter*(ms: int): MonoTime =
  ## The moment `ms` from now, clamped by `budgetMs`.
  getMonoTime() + initDuration(milliseconds = budgetMs(ms))

proc remainingMs*(deadline: MonoTime): int =
  ## Milliseconds left until `deadline` (may be <= 0 once it has lapsed).
  (deadline - getMonoTime()).inMilliseconds.int

proc recvTimeoutMs*(deadline: MonoTime): int =
  ## The SO_RCVTIMEO/SO_SNDTIMEO to arm for ONE blocking syscall that has to be over
  ## by `deadline`: whatever is actually left, floored at 1 ms.
  ##
  ## Callers arm this AFTER a readiness wait has already spent part of the budget, so
  ## the syscall that follows cannot overshoot the deadline by a second full budget
  ## (issue #442). The floor matters: a socket timeout of 0 means "block forever" on
  ## both POSIX and Winsock, so a lapsed deadline must never be armed as 0.
  result = remainingMs(deadline)
  if result < 1: result = 1

proc connectTimeoutMsg*(ms: int): string =
  ## The canonical connect-timeout message. Kept in one place so the wording is
  ## identical across backends (h1/h2 sync + async, and the h3 handshake).
  "navi: connect timed out after " & $ms & " ms"

proc readTimeoutMsg*(ms: int): string =
  ## The canonical per-read (stall) timeout message, shared by every backend.
  "navi: read timed out after " & $ms & " ms"

proc writeTimeoutMsg*(ms: int): string =
  ## The canonical message for a peer that stopped taking data (`readMs` bounds that
  ## as well).
  "navi: write timed out after " & $ms & " ms"
