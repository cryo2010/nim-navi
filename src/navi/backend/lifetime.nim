## Whether a client has been closed, and the connects to give up when it is.
##
## A connect suspends for as long as the peer likes, and nothing in `Navi.close` can see
## it: it may belong to a WebSocket, to a request without h2, or to a request whose caller
## has stopped waiting. It used to finish after the close, with a TLS context the close
## had freed (chronos) or one built for a client that would never free it (asyncdispatch).
##
## The object lives on `config.tls.contextStore`, the one thing of a client's that every
## connect is handed. With `-d:ssl` it is the base of the shared context store.

import ../core/response    # ClientClosedError

type
  AbortProc* = proc() {.closure, gcsafe, raises: [].}
  AbortHook* = ref object
    abort: AbortProc
  ClientLifetime* = ref object of RootObj
    closed: bool
    connects: seq[AbortHook]    ## the connects under way

proc isClosed*(store: RootRef): bool {.raises: [].} =
  ## False for a nil `store`: a bare `TlsConfig` belongs to no client.
  not store.isNil and cast[ClientLifetime](store).closed

proc closedError*(): ref ClientClosedError {.raises: [].} =
  newException(ClientClosedError, "navi: the client is closed")

proc requireOpen*(store: RootRef) {.raises: [ClientClosedError].} =
  if store.isClosed: raise closedError()

proc onClose*(store: RootRef, abort: AbortProc): AbortHook {.raises: [].} =
  ## Have `abort` called when the client closes, until `forget`. nil for a nil `store`.
  if store.isNil: return
  result = AbortHook(abort: abort)
  cast[ClientLifetime](store).connects.add result

proc forget*(store: RootRef, hook: AbortHook) {.raises: [].} =
  ## Also lets go of the hook's closure: the connect holds the hook and the closure holds
  ## the connect, a cycle that `--mm:arc` would never free.
  if store.isNil or hook.isNil: return
  hook.abort = nil
  let life = cast[ClientLifetime](store)
  let at = life.connects.find(hook)
  if at >= 0: life.connects.del(at)

proc closeLifetime*(store: RootRef) {.raises: [].} =
  ## Refuse every later connect and give up the ones under way. Idempotent. `Navi.close`
  ## calls this before anything else, so that it never waits for a peer.
  if store.isNil: return
  let life = cast[ClientLifetime](store)
  life.closed = true
  let connects = move life.connects
  for hook in connects:
    let abort = hook.abort      # nil if an earlier one had this connect end
    if abort != nil: abort()
