---
description: "Send requests: verbs, bodies, forms, files, headers, query parameters and redirects."
---

# Requests

Each HTTP verb has a proc on the client:

```nim
discard api.get(url)
discard api.head(url)
discard api.options(url)
discard api.delete(url)
discard api.post(url, body = payload)
discard api.put(url, body = payload)
discard api.patch(url, body = payload)
```

They are sugar over `request`, which takes the verb as an argument:

```nim
discard api.request(POST, url, body = payload)
```

A relative target resolves against [`config.prefixUrl`](/reference/configuration#requests):

```nim
api.config.prefixUrl = "https://api.example.com"
discard api.get("users/42")   # https://api.example.com/users/42
```

::: info Which URLs are accepted
`request`, `stream`, `sse` and `parallel` take `http` and `https`; `websocket` takes `ws` and `wss` as well.
The URL must name a host, which `https:///path` does not, and a port must be a number from 1 to 65535.
A host must not contain a blank, a control character or any of `\ % " < > @ ^ { | }` or a backtick.
Only an IPv6 address may stand in brackets, without a zone such as `%en0`. A user name or password needs `%5B` and
`%5D` instead, and cannot contain CR, LF, NUL or `\`.
Anything else raises `UrlError`, a `ValueError`, before anything is dialled, and is not retried. The same goes
for a URL that a middleware sets and for a redirect: one to `ftp://` is an error and is not followed.
:::

A space, a control character or a non-ASCII byte in the path or the query is sent as `%XX`, and what is
escaped already stays as it is. CR, LF and NUL raise `UrlError`. Escape what has a meaning in a URL, such as
`?` or `&` in a name, yourself or use [`params`](#query-parameters).

## Bodies

`body` is dispatched by its type. navi sets a matching `Content-Type` unless you set one yourself.

| `body` | Sent as | `Content-Type` |
| --- | --- | --- |
| `string` | the raw bytes | none; set your own |
| `JsonNode` | JSON | `application/json` |
| `Multipart` | form with files | `multipart/form-data` |
| any other value | JSON, through `std/jsonutils` | `application/json` |
| a producer or iterator | [a streamed upload](/guide/uploads) | none; set your own |

### JSON

Pass a `JsonNode`, or any object, ref or seq:

```nim
discard api.post(url, body = %*{"name": "navi"})

type Note = object
  title, body: string

discard api.post(url, body = Note(title: "hi", body: "there"))
```

### Forms

`form` sends url-encoded pairs. A typed `body` takes precedence over it.

```nim
discard api.post(url, form = @[("a", "1"), ("b", "2")])
```

### Files

Build a `Multipart` body from fields and file parts:

```nim
discard api.post(url, body = @[
  field("title", "Holiday"),
  filePart("photo", "beach.jpg", readFile("beach.jpg"), "image/jpeg"),
])
```

This holds the whole file in memory. For large files, [stream the upload](/guide/uploads).

## Headers

Pass headers for one request, or set them on the client for all of them:

```nim
discard api.get(url, headers = initHeaders({"accept": "application/json"}))

api.config.headers["x-client"] = "my-app"   # sent with every request
```

`Headers` are case-insensitive and keep their order:

```nim
var h = initHeaders({"accept": "application/json"})

h.add("x-trace", "abc")          # append, keeps duplicates
h["accept"] = "text/plain"       # replace
echo h.get("ACCEPT", "*/*")      # lookup with a default
echo h["accept"]                 # lookup that raises if the header is missing

for (name, value) in h.pairs:
  echo name, ": ", value
```

navi sets `Content-Length` itself, to the size of a buffered body. A value of yours is ignored.

## Query parameters

`params` appends a url-encoded query string to the target. It takes a seq or array of pairs, the
`@{}` form, or a `Table` or `OrderedTable`:

```nim
let res = api.get("/search", params = @{"q": "http client", "page": "2"})
# GET /search?q=http+client&page=2
```

::: tip
Pairs keep their order and allow duplicate keys: `@{"tag": "a", "tag": "b"}` gives `?tag=a&tag=b`. A plain
`Table` can do neither, so use pairs or an `OrderedTable` when order matters.
:::

## Redirects

navi follows up to 20 redirects, rewriting the method where HTTP asks for it. When a hop leaves the
origin, `Authorization` and `Proxy-Authorization` are dropped, and a `Host` header you set stays behind when the
host or port changes. Nobody gets to see the body of a response that navi follows, retries or answers, so navi
does not wait for it to end: beyond a moment and 32 KiB it drops the connection, or on HTTP/2 and HTTP/3 the
stream. Change the limit, or turn redirects off to handle them yourself:

::: warning Other credential headers follow a redirect
navi cannot tell which of your headers are secret. A credential in a header of its own, such as `X-Api-Key`, goes
with a redirect to whatever host it names, as with curl. For a server you do not trust with it, set
`maxRedirects = 0` and look at the `Location` first.
:::

```nim
api.config.maxRedirects = 0         # return the 3xx as it is
api.config.throwHttpErrors = false  # and do not raise for it
```

A request whose body is [streamed](/guide/uploads#replays) is not re-sent for a 307 or 308, because its
producer cannot rewind. Only a browser, which follows redirects itself, does send it again.
