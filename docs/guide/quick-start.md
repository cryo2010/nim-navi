---
description: "Create a navi client, configure it and send the first requests."
---

# Quick start

Save this as `app.nim`:

```nim
import navi

let api = newNavi()
let res = api.get("https://example.com")
echo res.status, " ", res.body
```

Build and run it:

```sh
nim c -r -d:ssl app.nim
```

## Go async

The async clients have the same calls. You `await` them:

::: code-group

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
import navi/js   # nim js -r app.nim

proc main() {.async.} =
  let api = newNavi()
  let res = await api.get("https://example.com")
  echo res.status, " ", res.body

discard main()
```

:::

The import re-exports what you need from the async library, such as `async`, `await` and `waitFor`.

::: info In this guide
Examples use the sync client where the calls are the same. On the async clients, add `await`. Snippets
that say `api` or `config` assume a client from `newNavi()` or a config from `initNaviConfig()`.
:::

## Configure the client

Every client has a live `config`. Set a base URL, default headers or a deadline once, and each request
uses them:

```nim
let api = newNavi()
api.config.prefixUrl = "https://api.example.com"
api.config.headers["accept"] = "application/json"
api.config.timeouts.total = 10_000   # ms

let user = api.get("users/42").data   # parsed JSON
echo user["name"].getStr
```

## Send data

The body's type decides how it is sent. A JSON node becomes `application/json`:

```nim
let created = api.post("users", body = %*{"name": "navi"})
echo created.status
```

## Handle errors

A non-2xx response raises `HttpError`, which carries the full response:

```nim
try:
  discard api.get("users/missing")
except HttpError as e:
  echo e.response.status, " ", e.response.body
```

## Next steps

- [Choosing a client](/guide/choosing-a-client): what differs between the four imports
- [Requests](/guide/requests) and [responses](/guide/responses): bodies, headers, query parameters, JSON
- [Retries](/guide/retries) and [timeouts](/guide/timeouts): what happens when a server is slow or down
- [Streaming downloads](/guide/downloads) and [WebSockets](/guide/websockets)
- [Configuration](/reference/configuration): every field and its default
- [Examples](/examples): complete programs
