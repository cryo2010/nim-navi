## Included by the three ws_h3 clients (`await` is a no-op on the sync one): what is refused
## of the answer to the handshake, and how a tunnel reads that ends without a close frame.
when defined(linux) and not declared(waitFor):
  proc threads(): int =
    for _ in walkDir("/proc/self/task"): inc result

template checkEnds(api: Navi, base: string) =
  block:
    for path in ["/pick", "/extend"]:
      var pumps = 0
      for i in 1 .. 6:
        var refused = ""
        try: discard await api.websocket(base & path)
        except WsHandshakeError as e: refused = $e.status & " " & e.msg
        doAssert refused.startsWith("200 navi: ") and "not offered" in refused, path & refused
        # The sync client drives each connection with a thread, which has to go with it.
        when declared(threads):
          if i == 1: pumps = threads()
          else:
            for _ in 1 .. 200:       # /proc may still list a thread that was joined
              if threads() <= pumps: break
              sleep(10)
            doAssert threads() <= pumps, $threads() & " threads, not " & $pumps
    for how in ["reset", "half", "bye"]:
      let ws = await api.websocket(base & "/send/" & how)
      let last = await ws.receive()
      doAssert last.kind == wmClose and last.closeCode == closeAbnormal, how & ": " & $last
      var why = ""
      try: discard await ws.receive()
      except IOError as e: why = e.msg
      doAssert "closed WebSocket" in why, how & ": " & why
      await ws.close()
    echo "H3_WS_ENDS_OK"
