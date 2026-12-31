---
description: "Basic, Bearer and Digest authentication."
---

# Authentication

Set `config.auth` once, and navi authenticates every request:

::: code-group

```nim [Bearer]
api.config.auth = bearerAuth("token")
```

```nim [Basic]
api.config.auth = basicAuth("user", "pass")
```

```nim [Digest]
api.config.auth = digestAuth("user", "pass")
```

:::

You can change it on a live client. It applies from the next request on: one that is under way
goes on with the credentials it began with.

- **Digest** needs a challenge from the server first. navi sends the request, reads the challenge from the 401
  response and answers it, with MD5 or SHA-256. A [streamed upload](/guide/uploads#replays) cannot be sent twice, so it
  does not work with Digest. In a browser navi answers a challenge only if it can see it: with one of another origin,
  if that exposes `WWW-Authenticate` (CORS), and never after a redirect. Such a request goes without the browser's
  cookies, since the browser would keep the challenge for its own login prompt.
- **An `Authorization` header** that you pass with a request takes precedence over `config.auth`.
- **Redirects** to another origin do not get the `Authorization` header. A key that you send in a header of its own,
  such as `X-Api-Key`, does go along: see [Redirects](/guide/requests#redirects).

A [WebSocket](/guide/websockets#subprotocols-and-handshakes) handshake gets Basic and Bearer too on the native clients,
but not Digest.

## Tokens that expire

To fetch or refresh a token as you go, use a [middleware](/guide/middleware#awaiting):

```nim
proc refreshToken(ctx: NaviContext): Future[void] {.async.} =
  ctx.req.headers["authorization"] = "Bearer " & await fetchToken()
  await ctx.next()
```

## See also

- [Client certificates](/guide/client-certificates) to authenticate with mutual TLS
- [Proxies](/guide/proxies) for proxy credentials
