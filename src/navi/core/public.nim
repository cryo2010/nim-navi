## Umbrella of the public, backend-agnostic surface. Entry modules re-export
## this so users get the full type/API set from a single import.

import ./headers, ./url, ./request, ./response, ./cancel
# Import the cookie module under an alias so a bare `cookies` module symbol is not
# in scope: it would otherwise collide with the `Navi.cookies` inspection accessor
# and mis-resolve `client.cookies` under the nim js async macro (the C backends
# tolerate the clash, js does not). Its exported symbols re-export unchanged. #374
import ./cookies as cookiejar
import ../backend/api
export response except oneReadErr
export cookiejar
# Without what only the engine, the backends and the included middleware use.
export api except accepts, tlsName
export headers except validateField, parseStatusLine, addFieldLine, parseSeconds, wireCap,
                      connectionFields, contentEncoding
export url except requireHttp, parseWsUrl, parsePort
export request except contentLength, setOnExpiry, expireAttempt, armExpiry, exchangeOf,
                      settings, callSettings, CallSettings, freeze, attach, raiseHttpError,
                      isSafe, noteStart, noteRedirect, noteAnswer, addAuth
export cancel except armHook, disarmHook, CancelHook, newCancelMark, CallEnded
