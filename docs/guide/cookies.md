---
description: "The per-client cookie jar: how cookies are stored, inspected and turned off."
---

# Cookies

Each client has its own in-memory cookie jar. navi stores the cookies a server sets and sends them with
later requests that match their domain, path and `Secure` attribute.

```nim
let api = newNavi()

discard api.get("https://example.com/login")     # the response sets a cookie
discard api.get("https://example.com/account")   # which is sent here
```

A `Cookie` header you pass yourself is sent as it is, and the jar stays out of that request.

The handshake of a [WebSocket](/guide/websockets) is a request like any other here. On `navi/js` the runtime does it, and
its own cookies are the only ones that go along.

## Inspecting the jar

`api.cookies` is a read-only snapshot:

```nim
for c in api.cookies:
  echo c.name, "=", c.value, " domain=", c.domain, " path=", c.path
  if c.secure: echo "  secure"
  if c.expires.isSome: echo "  expires ", c.expires.get
```

For a quick look on the native clients, `echo api.jar` prints one cookie per line.

## Turning cookies off

A client that acts for several users, as a proxy does, must not mix up their cookies. Without a jar it
neither keeps nor sends any of its own. A `Cookie` header you pass still goes out.

```nim
api.jar = nil   # native clients only
```

## Rules

- `Max-Age` wins over `Expires`, and longer paths are sent first (RFC 6265).
- `__Host-` and `__Secure-` cookies are enforced per RFC 6265bis: they are rejected unless they are Secure
  and set over https. `__Host-` cookies must also be host-only with `Path=/`.
- A `Domain` that is a top-level domain or part of an IP address is refused. navi has no public suffix list, so it
  does accept `Domain=co.uk` from `shop.co.uk`. Give clients for sites that do not trust each other their own jars.
- The jar holds 180 cookies per domain and 3,000 in total. When it is full, expired cookies make room first. Then the
  site with the most cookies gives some up: those set without TLS first, then those that have not been used for longest.
  A site is the last two labels of a domain; where strangers share those, as under `co.uk`, the last three decide next.
  A cookie of more than 4,096 bytes (name and value) is not stored.
- The `Cookie` line of a request has at most 8,190 bytes, since many servers refuse a longer one. Cookies that do not
  fit are left out, longer paths being served first.
- The jar is not saved between runs.
- In a browser, `navi/js` leaves cookies to the browser's own store. They go along with requests to other origins too,
  as far as the browser allows it, but not with one that uses [Digest](/guide/authentication).
