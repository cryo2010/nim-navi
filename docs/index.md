---
# The home layout never shows the sidebar, so this is a doc page; the theme
# renders the hero and feature cards.
layout: doc
aside: false
editLink: false
lastUpdated: false
prev: false
next: false
description: "A fast HTTP/1.1-3 client for Nim with TLS, streaming, SSE and WebSockets."
hero:
  name: navi
  text: HTTP/1.1, 2 and 3 for Nim
  tagline: A fast client with TLS, streaming, SSE and WebSockets. One API for sync, async, chronos and JavaScript.
  actions:
    - theme: brand
      text: Quick start
      link: /guide/quick-start
    - theme: alt
      text: Installation
      link: /guide/installation
    - theme: alt
      text: GitHub
      link: https://github.com/cryo2010/nim-navi
features:
  - title: One API, four clients
    details: Sync, asyncdispatch, chronos and JavaScript share the same calls. Pick one with a single import.
    link: /guide/choosing-a-client
  - title: Three protocols
    details: HTTP/1.1 and multiplexed HTTP/2 out of the box, HTTP/3 over QUIC with one build flag.
    link: /guide/http2-and-http3
  - title: Resilient by default
    details: Retries with backoff, redirects, Happy Eyeballs, connection reuse and deadlines for every phase.
    link: /guide/retries
  - title: Streaming with backpressure
    details: Constant-memory uploads and downloads, and full-duplex exchanges over every protocol.
    link: /guide/downloads
  - title: Real time
    details: Server-Sent Events that reconnect on their own, and WebSockets over HTTP/1.1, 2 and 3.
    link: /guide/server-sent-events
  - title: Secure by default
    details: Certificates are verified unless you opt out. Add mTLS, key pinning, private CAs and version floors as needed.
    link: /guide/security
---

## A first look

::: code-group

```nim [sync]
import navi

let api = newNavi()
let res = api.get("https://example.com")
echo res.status, " ", res.body
```

```nim [asyncdispatch]
import navi/asyncdispatch

proc main() {.async.} =
  let api = newNavi()
  let res = await api.get("https://example.com")
  echo res.status, " ", res.body

waitFor main()
```

```nim [chronos]
import navi/chronos

proc main() {.async.} =
  let api = newNavi()
  let res = await api.get("https://example.com")
  echo res.status, " ", res.body

waitFor main()
```

```nim [js]
import navi/js   # compiles with `nim js`, runs over the runtime's fetch

proc main() {.async.} =
  let api = newNavi()
  let res = await api.get("https://example.com")
  echo res.status, " ", res.body

discard main()
```

:::

Add navi to your project, then compile with `-d:ssl` for https:

```sh
nimble add navi
nim c -r -d:ssl app.nim
```
