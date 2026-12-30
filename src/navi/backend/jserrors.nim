## Errors at the border to the JavaScript runtime.
##
## What the runtime throws is no Nim exception: `except CatchableError` lets it pass, and
## the program ends. So every call into the runtime and every `await` of one of its
## promises catches it with a bare `except` and turns it into the documented type here.
## JavaScript-only, compiled solely through `import navi/js`.

when not defined(js):
  {.error: "navi/backend/jserrors is JavaScript-only; compile with `nim js` via `import navi/js`.".}

import std/jsffi
import ../core/response

proc caughtJsError(): JsObject =
  ## The raw JS value of the exception being handled (Nim's `lastJSError`). Only
  ## meaningful inside an `except` branch, before any `await` replaces it.
  {.emit: "`result` = lastJSError;".}
proc causeCode(e: JsObject): cstring {.importjs:
  "((e) => { const c = e && e.cause; return String((c && (c.code || (c.cause && c.cause.code))) || ''); })(#)".}
  ## `err.cause.code` (or one level deeper), e.g. ECONNRESET / UND_ERR_SOCKET; "" if none.
proc causeMsg(e: JsObject): cstring {.importjs:
  "((e) => { const c = e && e.cause; return c ? String(c.message !== undefined ? c.message : c) : ''; })(#)".}
  ## `err.cause.message`, e.g. "other side closed"; "" if there is no cause.

const raceCauseCodes = ["ECONNRESET", "EPIPE", "ECONNABORTED",
                        "UND_ERR_SOCKET", "UND_ERR_CLOSED"]
  ## Socket-level causes of a `fetch` rejection: the connection died after it was
  ## picked (typically a reused keep-alive socket the peer closed) and no response
  ## had begun, since `fetch` resolves once the headers arrive. Connect-phase codes
  ## (ECONNREFUSED, ENOTFOUND, UND_ERR_CONNECT_TIMEOUT) are deliberately absent.

proc rethrow*(e: ref Exception) {.noreturn.} =
  ## Raise `e` as it is. A `raise` does two things to it on this backend: it renames it to
  ## the static type of the expression, `CatchableError` for one that was stored, and if no
  ## `try` in the program is under way, it throws a plain JS `Error` instead. That is no
  ## Nim exception, though a `try` may well be around the `await` that comes later.
  ##
  ## If none is, the runtime reports the error, for which it looks at `stack`.
  let report = cstring("Error: unhandled exception: " & e.msg & " [" & $e.name & "]")
  {.emit: [e, ".stack = ", report, ";\nthrow ", e, ";"].}

proc newError*(T: typedesc, msg: string): ref T =
  ## `newException` with the name that otherwise only a `raise` sets.
  result = newException(T, msg)
  result.name = cstring($T)

template fail*(T: typedesc, msg: string) =
  ## `raise newException(T, msg)`, but always a Nim exception; see `rethrow`.
  rethrow newError(T, msg)

proc caught*(prefix: string, sending = false): ref CatchableError =
  ## The error being handled as a Nim exception, for the start of a bare `except`. A Nim
  ## one is returned as it is (a Defect goes on its way), any other becomes an `IOError`:
  ## `prefix & message (code: cause message)`. undici's `fetch` rejects with a bare
  ## TypeError("fetch failed") and puts the real reason in `err.cause`; dropping it made a
  ## failure undiagnosable.
  ##
  ## `sending` is for a `fetch` that was rejected. A socket-level cause is a
  ## `KeepAliveRaceError` then: the request may have been written
  ## but no response began, the same ambiguous outcome the native engine raises for a
  ## dropped pooled connection, so the retry layer replays it only when that is safe
  ## (an idempotent method, or an Idempotency-Key; RFC 9110 9.2.2). Anything else
  ## (DNS, refused, TLS, a browser's causeless "Failed to fetch") stays a plain IOError.
  let nimError = getCurrentException()
  if nimError != nil:
    if not (nimError of CatchableError): rethrow nimError
    return (ref CatchableError)(nimError)
  let e = caughtJsError()
  let code = $causeCode(e)
  let cmsg = $causeMsg(e)
  var msg = prefix & getCurrentExceptionMsg()
  if code.len > 0 and cmsg.len > 0 and cmsg != code: msg.add " (" & code & ": " & cmsg & ")"
  elif code.len > 0: msg.add " (" & code & ")"
  elif cmsg.len > 0: msg.add " (" & cmsg & ")"
  if sending and code in raceCauseCodes:
    result = newError(KeepAliveRaceError, msg)
  else:
    result = newError(IOError, msg)

template refuse*(what: string, call: untyped) =
  ## Run a `call` into the runtime that throws if the caller's arguments are wrong, as a
  ## `ValueError`.
  try: call
  except:  # noqa: bare - see the module comment
    fail(ValueError, "navi: " & what & ": " & getCurrentExceptionMsg())

template checked*(call: untyped) =
  ## Run a check of the shared code, whose `raise` has to be in a `try` to be a Nim
  ## exception; see `rethrow`.
  try: call
  except CatchableError as e: rethrow e
