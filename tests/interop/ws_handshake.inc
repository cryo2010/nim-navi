## Included by the ws_h2 and ws_h3 clients: what an Extended CONNECT handshake answers
## (`await` is a no-op on the sync client). Both servers select the last subprotocol
## offered, refuse `/refuse` with a 403, set a cookie, and tell the credentials and
## cookies that they got.
template checkHandshake(api: Navi, base: string) =
  block:
    api.config.auth = bearerAuth("t")
    var got = ""
    for _ in 1 .. 2:                  # the first answer has set the cookie at the latest
      let known = await api.websocket(base & "/known")
      got = known.headers.get("x-got")
      await known.abort()
    doAssert got == "Bearer t|met=1", got
    let chosen = await api.websocket(base & "/chat",
                                     initHeaders({"Sec-WebSocket-Protocol": "chat, json"}))
    doAssert chosen.protocol == "json", "protocol: [" & chosen.protocol & "]"
    doAssert chosen.headers.get("x-origin") == "interop"
    await chosen.abort()
    await chosen.abort()              # idempotent
    var refused = ""
    try: discard await api.websocket(base & "/refuse")
    except WsHandshakeError as e:
      refused = $e.status & " " & e.headers.get("x-reason") & ": " & e.msg
    doAssert refused.startsWith("403 no entry: navi: WebSocket over h") and
      " rejected with :status 403" in refused, refused
