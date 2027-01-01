# Changelog

All notable changes to navi are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) from 1.0.0
onward (pre-1.0, minor versions may include breaking changes).

## [Unreleased]

### Security
- **An empty `Transfer-Encoding` header no longer makes a streamed HTTP/1.1 upload unframed.**
  It was sent as it was, and `chunked` was not added, so that a server took the body for the
  next request on the connection. An application that passes on header fields of its users let
  them send requests of their own. navi now raises `ValueError`, as it did for any other value
  that does not end in `chunked`, and for a list with an empty element (#685).
- **A cookie with a control character is not stored.** navi sent it back with every later
  request, and many servers answer such a request with an error. With `Domain` a server could
  shut a client out of the other hosts of its domain that way, as with curl's CVE-2022-35252 (#687).
- **A flood of TLS records without data no longer switches the timeouts off.** OpenSSL works
  through any number of HelloRequests, session tickets or KeyUpdates in one call. A server
  that sent them fast enough kept a request, a WebSocket or an https:// proxy's handshake
  from ever timing out, and stopped the whole event loop on asyncdispatch and chronos, even
  from an idle pooled connection. During the handshake no key is needed for that, so anyone
  on the network path could do it. All native clients now interrupt OpenSSL after a while,
  look at the timeouts, and let other tasks run. On chronos the answers to KeyUpdates no
  longer pile up in memory while a write is stuck (#632).
- **A server refused by `pinnedKeys` or `verifyCallback` no longer gets the client
  certificate.** Over HTTP/1.1 and HTTP/2 both ran after the handshake, when it had been sent
  already. They now run inside it, as they did over HTTP/3 (#637).
- **`config.http` is strict before the request, not after it.** With `{H2}`, a server that
  speaks only HTTP/1.1 got the request and carried it out, and then the call raised
  `ProtocolError`; `stream` and `sse` did not raise at all. navi now looks at the outcome of
  the TLS handshake first, for `request`, `stream`, `sse` and `parallel`, and does not retry.
  An event stream whose reconnect meets such a server ends with that error.
  An `http://` URL is not dialled at all unless the set has `H1`, also for `{H3}`, since only
  an `https://` origin can offer HTTP/3 (#636).
- **A damaged certificate is an error wherever it is.** One behind a good one in `caBundle`,
  `certPem` or `certFile` was dropped silently, sometimes with the good one that followed.
  `clearTlsSecrets` raises for one in the client's own chain too (#638).
- **A NUL in a `TlsConfig` field raises `ValueError`.** `caFile`, `certFile`, `keyFile`,
  `pkcs12File`, `password`, `ciphers` and `cipherSuites` were cut off there, which meant
  another file, a shorter password or fewer ciphers than the config said (#639).
- **CR, LF or NUL in the user name or password of a URL raises `UrlError`.** They were
  dropped with the rest of it, while other programs read such a URL differently (#640).
- **A URL that is not `http` or `https` is no longer sent in cleartext.** `request`,
  `stream`, `sse` and `parallel` took any scheme, `wss` and `ftp` too, for plain HTTP on
  port 80, and followed a redirect to one. They now raise `UrlError`, a `ValueError`,
  before they dial. `websocket` still takes `ws`, `wss`, `http` and `https`, and refuses
  the rest. On `navi/js` a target without a scheme, such as `/items`, went to the host
  `items`; it is now relative to the page, and an error where there is no page (#507).
- **A malformed port or host is refused instead of guessed at.** `http://h:73:00/` went to
  port 7300, as did `h:+7300`, and `http://evil.test\.good.test/` counted as a host in
  `good.test`, so the cookies of that domain went out for it, to `evil.test` if a proxy
  reads the `\` as a `/`. A host with a `\`, a `%`, a blank or the like now raises
  `UrlError`, and so do brackets around anything but an IPv6 address, a `\` or a bracket
  before the `@`, and CR, LF or NUL in the target. That happens before the dial, also for
  the `Location` of a redirect and a host that a middleware sets, and is not retried.
- **An `https://` proxy is now spoken to over TLS.** navi used to read `https://` as
  "an HTTP proxy" and connect to it in cleartext, on port 80 by default, so the proxy
  credentials, the target's name and every http request could be read on the way. The
  sync, asyncdispatch and chronos clients now verify the proxy's certificate against
  the proxy's host name before they send it anything, then run the target's own TLS
  inside the tunnel. `caFile`, `caBundle`, TLS versions, ciphers and session resumption
  apply to the proxy as well; `pinnedKeys`, `verifyCallback`, the client certificate
  and `insecureSkipVerify` concern the target only, so the proxy is always verified.
  The default port is 443, and a proxy that only speaks cleartext must now be written
  as `http://` (#483).
- **Proxy credentials go to the proxy only.** A `Proxy-Authorization` header set by the
  caller was also sent to the origin: directly, inside a tunnel, over h2 and h3, and in
  a WebSocket handshake. It is now written only where an HTTP proxy reads the request
  itself, and is refused as a trailer field (#483).
- **HTTP/3 no longer goes around a configured proxy or Unix socket.** Once an origin had
  advertised h3, later requests went to it directly over UDP. A WebSocket over h3 with
  a proxy raises instead (#483).
- **On a Mac without OpenSSL 3, a wrong server is refused during the handshake.** Apple's
  LibreSSL cannot be told the expected name, so navi checked it afterwards, when a
  configured client certificate had already been shown to the wrong server. It also
  accepted certificates signed with MD5 or SHA-1, or with 1024-bit keys. navi now checks
  all of that itself, inside the handshake, on every LibreSSL and on any library without
  these functions, for proxies as well as targets.
- **HTTP/3: an answer that comes before the request is out no longer frees its body.** The
  QUIC libraries went on reading the body from memory that navi had given back: a crash,
  or the bytes of another request, to whatever server, sent to this one. The rest of a
  body from a producer was dropped, but its end was sent, so that the server took the part
  for the whole. The same went for what had to be sent again after a packet loss, for a
  cancelled request and a dropped stream. The body now stays until QUIC has closed the
  stream, and the server gets a reset instead of the end. The caller has the early answer
  as before. Release 0.11.0 has this error too.
- **HTTP/3: a hostile server can no longer hold a request beyond its limits.**
  `maxResponseBytes` ends a buffered response at once: navi dropped what was too much, but
  waited for the end of a response that may have none. It is now the setting of the moment,
  not the one from when the connection was opened. A header or trailer section over
  128 KiB raises `HeaderTooLargeError`, as over h1 and h2; it had no limit. A flood of
  datagrams, which anyone who can fake the server's address can send, no longer keeps
  the client from looking at its timeouts. Nor does a body producer, once the server has
  refused the rest of the body.
- **asyncdispatch, chronos: an HTTP/3 server that never ends the requests that were given
  up costs a bounded amount of memory.** They were kept for as long as the connection, and
  once the server allowed no more of them each later request failed or went over h2 or
  h1. Such a connection now gets no new ones, and is closed when the others are done.
- **HTTP/3: the fields of an interim (1xx) response are dropped**, as over h1 and h2. They
  were taken for fields of the final response, cookies included, and piled up without end.
- **asyncdispatch, chronos: an HTTP/3 server that sends a GOAWAY after every handshake
  costs one connection for all the requests that wait for it**, which then go over h2 or
  h1, and not one for each of them.
- **chronos: a cancelled upload no longer puts foreign memory on the wire.** chronos goes
  on sending a write it had queued when that write is cancelled, but frees its bytes, so
  the peer could be sent whatever the heap held there next, in the clear even on a TLS
  connection. navi keeps the bytes until they are out.
- **chronos: closing a client during a TLS connect no longer uses freed memory.** `close`
  freed the shared `SSL_CTX` that a connect still waiting for the TCP connection or the
  proxy was about to build its session from. See "Changed" for what such a connect does
  now.
- **orc: dropping a `StreamResponse`, `SseStream`, `WebSocket` or sync client without
  closing it can no longer crash.** When it was part of a reference cycle, the cycle
  collector had freed what its destructor used. On all three native clients it now closes
  the connection in every case; a dropped WebSocket used to leave it open for good.
- **asyncdispatch, chronos: a request that the server answered early is not sent twice.**
  When an h2 server answered in full while the body was still being uploaded and then cut
  the connection, or stopped reading, the response was thrown away. The request could be
  sent again, and so be processed twice, although it was a POST. The response is now
  returned. Only a request that the server refused, that its GOAWAY leaves out, or of
  which nothing had been sent counts as unprocessed.
- **A `Request` no longer holds the proxy's credentials.** They stay with the connection
  and are added when the request is written, so middleware that logs a request cannot
  log them.
- **A malformed HTTP/2 response is refused** on all three native clients, as RFC 9113 8.1.1
  demands: DATA before the headers, a missing, repeated or senseless `:status`, unknown or
  misplaced pseudo-header fields, uppercase names, control characters. One without headers
  was reported as a response with status 0. On http/1.1 a CR, LF or NUL inside a header,
  a trailer or a chunk size, and a status that is not three digits, are errors as well.
- **A request is not sent again once its h2 response has begun**, whatever the server says
  afterwards. A GOAWAY or REFUSED_STREAM that came after the headers made it count as
  unprocessed, so that a POST could be processed several times.
- **A streamed upload that is given up can no longer look complete**, with `request()` as with
  `stream()`. If the producer reported the end of the body after the token had tripped or
  `timeouts.total` was up (one that answers its cancellation with `""`, for example), or if
  an async request was cancelled in the moment between the response headers and the handle,
  the body was ended in an orderly way, so that the server took the part it had for all of it.
  The same goes for a producer that a middleware puts in or reads itself, and on
  chronos for cancelling the future of a request over HTTP/3.
- **asyncdispatch, chronos: a `stream()` given up while nobody reads it sends no more of its
  body.** After a cancelled token or `timeouts.total` the upload went on as soon as the
  server took data again, and was completed: always over h2 if the body was a string, and
  otherwise by what had been handed to the connection.
- **A server can no longer crash the client with a huge lifetime.** `Max-Age` of a cookie or
  `ma=` of an `Alt-Svc` near 2^63 raised an `OverflowDefect`. Both are cut to ten years.
- **A malformed date in a response can no longer end the program.** A cut-off zone, a minute
  of 60 or a second of 61 in the `Expires` of a cookie, in `Retry-After`, or, with
  `mw.cache()`, in `Expires` or `Date`, raised a Defect that no handler catches. navi now
  reads dates with a parser of its own that cannot raise, and takes all three forms of
  RFC 9110. A long `Retry-After` without a limit in `retry.maxDelay` overflowed the timer in
  the same way; no wait is longer than about 24 days now. An `Alt-Svc` port over 65535 is
  ignored (#530).
- **A cookie can no longer be set for a whole top-level domain or for parts of an IP
  address.** `Domain=com` was accepted, and so was `Domain=0.0.1` from 127.0.0.1, whose
  cookie then went to 10.0.0.1. Such a cookie is refused, unless the attribute names the
  host itself: then it is sent to that host only. navi has no public suffix list, so a
  `Domain=co.uk` is still taken (#535).
- **A server can no longer fill the cookie jar without end.** The jar kept every cookie,
  and storing one compared it with all the others: a server that set 4,000 per response
  held the client up for seconds after a few requests, on the async clients the whole
  event loop. The jar now holds 180 cookies per domain and 3,000 in total, of at most
  4,096 bytes each (name and value). Expired ones make room first, then those of the site
  with the most, so that no site can push out the cookies of the others. The `Cookie` line
  of a request has at most 8,190 bytes (#532).
- **A plain http response can no longer replace a `Secure` cookie.** Anyone on the network
  can forge one, and so could put a session of their own in place of yours. Without TLS a
  server can now neither replace, delete nor shadow a `Secure` cookie, nor set one, as
  RFC 6265bis 5.7 demands (#537).
- **A redirect with `..` segments can no longer send credentials to another host through an
  http proxy.** `Location: /a/../../.evil.test/` lost its leading slash, so that navi asked
  the proxy for `http://a.test.evil.test/`, `Authorization` and cookies included. Without a
  proxy the request line was invalid. A `Location` is now resolved exactly as RFC 3986
  says (#531).
- **A `Host` header you set stays with the server it was meant for.** A redirect to another
  host or port took it along, which told an internal name to a stranger, or made the
  target answer for the wrong site. The target now gets the host of its own URL (#539).
- **sync: nothing is written to a WebSocket's connection after `close`.** A `receive` after
  your own `close` still worked through what had arrived before, and answered a ping among
  it. The pong went to the closed descriptor, which may have been another socket of the
  program by then, or into a freed TLS session or h3 connection.
- **A line break in the content type of a multipart part raises a `ValueError`.** It was sent
  as it is, so whoever chose the content type of an upload could add header fields to the
  part, or replace its content. The same goes for a NUL there and in a name (#560).
- `HTTP_PROXY` is ignored in a CGI process, where a remote client can set it with a
  `Proxy:` header ("httpoxy"); the lowercase `http_proxy` still works, except on
  Windows, where the two are one variable (#483).
- **An HTTP/1.1 chunk size is read as it is, or refused.** One over 64 bits wrapped around, so
  that `10000000000000005` counted as 5, and `0x5`, `#5` and `0_5` were sizes too. Behind a
  proxy that reads them otherwise, a server could make navi take part of one response for
  the next (#518).
- **An HTTP/1.1 response with a transfer coding that navi cannot undo is refused.** Of several
  `Transfer-Encoding` lines only the first counted, and any coding but `chunked` was
  ignored: the coded bytes, or the chunk framing, came back as the body of a good response,
  and an empty first line went around the check that refuses `chunked` beside a
  `Content-Length`. `chunked` named twice, on one line or two, is refused as well: such a body
  may be chunked once or twice, and nothing tells which (#519).
- **A folded HTTP/1.1 header line continues its field.** navi took it for a field of its own, so
  that text a server echoes in a header could set a cookie or cut the body short, or it
  dropped the line. It becomes a blank in the value now, also in trailers and in the
  answer to a WebSocket handshake (#520).
- **navi sends the length of the body it sends.** A `Content-Length` set by the caller went out
  as it was, so that with a proxy or middleware that forwards headers and changes the body
  the rest of a body could be read as another request, or the next request as a body. It is
  ignored now, except for a 0 without a body, and a buffered body has its length over h2 and
  h3 as well. A WebSocket handshake sends neither
  `Content-Length` nor `Transfer-Encoding`. Nor can a caller's `Connection` name these two
  or `Host`, which a proxy would then remove (#517).
- **`maxResponseBytes` ends a buffered HTTP/1.1 response at once.** The body was read to its
  end first, so a server that never ended it, or sent a very large one, could take the
  process out of memory. The request now ends as soon as the cap is passed, or at the
  headers if the `Content-Length` says so, and is not sent again: a second answer would be
  no smaller (#516).
- **`mw.cache` has a memory limit.** It kept every response for good. `newCacheStore` now
  takes `maxBytes` (64 MiB) and `maxEntries` (10,000), drops the least recently used
  responses beyond that, and does not store one over a quarter of `maxBytes` (#545).
- **`mw.cache` no longer serves the response of one user to another.** With a shared store,
  or an `Authorization` header per request, the second user got what the first had
  fetched. A response is now only reused for the credentials it was fetched with
  (`config.auth` or the header) and for the same `Host` header, and `Vary` also sees the
  cookies the jar adds. A 304 for another user confirms nothing. A
  middleware that sets credentials (`mw.bearer`, `mw.basic`) must come before `mw.cache`:
  after it, nothing is reused (#543).
- **`mw.cache` no longer stores the answer of a redirect's target under the original URL.**
  A single `302`, `no-store` or not, could replace the page for as long as its target
  liked. The answer to a redirected request is not stored at all now (#544).
- **`websocket()` refuses CR, LF and NUL in headers and URLs over h2 and h3 too.** Only the
  http/1.1 handshake did. Over the others a value like `b\r\nX-Evil: 1` reached the server,
  which is header injection behind a gateway that translates to http/1.1. A header now raises
  `ValueError` and a URL `UrlError` before anything is dialled, on every protocol.
- **`maxMessageBytes` ends a WebSocket message before it is stored.** navi used to receive a
  whole frame before it looked at its size, so with a limit of 1000 bytes a server could still
  have some 230 MB of memory taken per socket, by one frame of 60 MB. `receive` now closes with
  1009 and raises `WsMessageTooLarge` as soon as a frame's header tells that the message will
  not fit. A large frame also takes about one and a half times its size of memory with the sync
  client and two and a half with the async ones, no longer four, and only as it arrives.
- **`navi/js`: a WebSocket server can no longer end a Node program.** Node's `WebSocket`
  throws where nothing can catch it when the server selects a subprotocol that nobody
  offered. The opening now fails with an `IOError`, as in a browser. The guide lists what
  else navi cannot keep the runtime from ("What the runtime decides") (#617).

### Fixed
- **`Content-Length` is taken out of a `Connection` header also with a form feed or vertical
  tab around it**, which some proxies trim. They would have removed the length of the body, as
  the header told them to (#690).
- **An IPv6 host whose IPv4 part has a leading zero is refused**, as in
  `http://[::ffff:00.2.3.4]/`. Some software reads such a number as octal (#686).
- **A WebSocket handshake no longer sends header fields that are for the next hop only**: one
  that the caller's `Connection` header names and, over HTTP/1.1, `TE`, `Keep-Alive`,
  `Proxy-Connection` and `HTTP2-Settings`. navi replaces the `Connection` header there, so that
  a proxy could not tell. Over HTTP/3 a `TE` other than `trailers` is gone as well, for which a
  strict server resets the stream, so that the WebSocket did not open (#684).
- **chronos: a redirect to https in a program built without `-d:ssl` leaves no connection
  open.** With `config.unixSocket` the client connected before it found out that it cannot do
  https, and never closed that connection. So a server that redirects every request could
  take all descriptors of the program (#688).
- **On Windows a write of the chronos client that `close` cut off raises an `IOError`.** It
  was an error type of chronos there, which nothing in navi or its docs mentions.
- **`timeouts.attempt` bounds the opening of a `websocket()`**, on all clients, as it does that
  of a `stream()`. With only `attempt` set, a server that did not answer was waited for without
  end (#633).
- **`sse()` raises a `TimeoutError` that names the timeout which expired**, also when it is
  `idleTimeoutMs`. On asyncdispatch and chronos any timeout during the opening was an
  `IOError` about "45000 ms", even that of `timeouts.connect`; on `navi/js` it was an
  `IOError` as well. A connect timeout on the sync client names the configured limit, not what
  name lookup had left of it (#634).
- **An IPv6 zone in a URL raises `UrlError`.** `http://[fe80::1%25en0]/` was accepted, but the
  zone was ignored for the connect and sent to the server in the `Host` header. The same goes
  for one in a proxy URL (#635).
- **chronos: a cancelled or timed-out call ends with that error whatever its middleware
  does.**
  One that caught every `CatchableError` caught the cancellation too, so its fallback was
  returned, or its retries went on. `cancel()` is not lost any more either if it comes
  together with an answer that is to be retried, nor the cancellation of a `receive` that is
  saying goodbye to a WebSocket peer (#642, #649).
- **`timeouts.total` and `cancel()` end a call also when a middleware goes on calling
  `next()` after every error.** On all four clients such a loop kept the call going for ever,
  and on the async ones it kept the event loop busy, so that nothing else in the program ran.
  `next()` now only raises once the call is over, and a middleware that asks yet again is
  ended (#641).
- **A change of the config no longer reaches into requests that are under way.** `auth`,
  `maxResponseBytes`, `decompress`, `maxRedirects` and more were read again in the middle of a
  call, so that a digest challenge could be answered with the credentials that were meant for
  the next request. A call now keeps the settings and the middleware it began with, and so
  does the opening of a WebSocket. Over HTTP/2 on the async clients, `decompress` for a
  `stream()` was that of whoever had opened the connection (#646).
- **The cache keeps several variants of a URL.** With `Vary` there was room for one, so that
  requests which alternate between, say, two `Accept-Language` values never got a hit. Up to
  16 are kept now, within the limits of the store, and an unsafe request drops them all (#648).
- **The cache no longer takes a long expired response for one that has just expired.** An
  `Expires` before the `Date` counted as zero seconds, so that a request with
  `max-stale=100` got a response that had expired 1000 seconds before it was sent (#647).
- **`retry.limit` applies to the verbs in `retry.methods` only.** A connection that closed
  before the answer had a `POST` with an `Idempotency-Key`, or any request that the server
  proved it had not processed, sent up to `limit` more times, even with `methods` empty. The
  one replay at once on a broken pooled connection stays as documented. Add `POST` to
  `methods` to have one retried (#645).
- **HTTP/2, HTTP/3: a header value with a blank at either end no longer breaks the connection.**
  Over HTTP/1.1 the receiver ignores such a blank, as in `bearerAuth("tok ")`, or
  `bearerAuth("")` for a token that is not set. Over HTTP/2 it makes the request malformed,
  and a strict server closed the connection under every other request on it. navi now takes
  the blanks off, in trailers and WebSocket handshakes too (#643).
- **A `__Host-` cookie without `Path=/` is refused.** One without the attribute was stored if
  the default path happened to be `/`, as was one with an empty or relative `Path`, where
  RFC 6265bis has the attribute present and `/` (#644).
- **HTTP/2: an oversized header section costs its own request only (#620).** One over 128 KiB,
  or 256 KiB decoded, raised an `IOError` and, on the async clients, took down every other
  request on the connection. It now raises `HeaderTooLargeError`, as over HTTP/1.1 and
  HTTP/3, and the connection goes on. One of more than 1 MiB still ends the connection, and
  so does an endless run of empty CONTINUATION frames, which had no limit.
- **HTTP/2, async clients: an expired `timeouts.read` is a `TimeoutError` (#619).** It was a
  `KeepAliveRaceError`, or an `IOError` once the response had begun, and with
  `retry.limit = 0` an idempotent request was silently sent again. As over HTTP/1.1, only `retry.limit` now
  allows another attempt. A WebSocket send that it ends raises `TimeoutError` too. The limit
  runs only while somebody waits for the server: it no longer ends a WebSocket (#670) or a
  download that nobody reads from just now, nor cuts short a request that starts on a
  connection which had been silent for a while. A connection that stays silent gets no new
  requests, even if each of them gives up before the limit.
- **Requests that share a connect which fails no longer stall the event loop (#618).** All got
  the same exception object, and its trace grew with each: with asyncdispatch 1000 requests
  took over 6 seconds. Each now gets an error of its own, over HTTP/3 as well.
- **A request that the server did not process is tried again on a new connection as well
  (#624).** If it was refused on the connection it had opened itself it failed at once,
  although others that had joined it there were sent again. The same went for a whole
  `parallel()` batch. It is now sent again up to twice, and never with `retry.noReplay`.
- **WebSocket over HTTP/2, sync client: it waits until the server allows a stream (#621)**, like
  the async clients, instead of opening one against a limit of 0. One that the server
  refuses is an `UnprocessedError` on every client; here it was an `IOError` (#622).
- **HTTP/2: a complete response is no longer lost to a bad WINDOW_UPDATE behind it (#623).**
- **HTTP/2: more protocol errors of the server are noticed (#625).** ENABLE_PUSH other than 0,
  ENABLE_CONNECT_PROTOCOL above 1 or taken back, PRIORITY on stream 0, and DATA, RST_STREAM or
  WINDOW_UPDATE on a stream that was never opened now end the connection, as RFC 9113 and
  RFC 8441 say.
- **WebSocket over TLS, sync and asyncdispatch: messages that have arrived are no longer lost
  when a send crosses the peer's close (#667).** The first send that failed left a record in
  OpenSSL, and the next one made it give up the session, with all that had not been read yet.
  `receive` then reported 1006 at once. It now returns those messages first, as it did on
  chronos and without TLS. The sync client lost them over HTTP/2 as well, and there also an
  answer that refuses the handshake.
- **The WebSocket handshake carries `config.headers`, `config.auth` and the client's cookies
  (#668).** They were left out without a word, so a server that wants a token refused with
  401. The `headers` argument wins, `Secure` cookies only go out over `wss`, and cookies that
  the answer sets are kept. A Digest challenge is not answered. On `navi/js` the runtime
  decides what goes along, as before.
- **A `ws.stream()` reader can be left in the middle of its message (#669).** The next
  `receive` or `stream` closed the connection with 1002 and blamed the server. It now skips
  the rest of the message, and the reader that was left raises an `IOError`. `stream` also
  takes over a message of which a `receive` that timed out had read a part.
- **asyncdispatch, chronos: a peer that takes nothing for `timeouts.read` is always a
  `TimeoutError` (#671).** When it was the answer to a ping that got stuck, `receive` often
  returned `wmClose` with 1006 instead, and an HTTP/1.1 upload to a server that went on
  sending interim responses could fail with an `IOError` that said the connection was closed.
  So could one over HTTP/2. A WebSocket over HTTP/2 whose peer answers no PING
  (`timeouts.h2KeepAlive`) raises `TimeoutError` as well, not `wmClose` with 1006.
- **HTTP/3: a malformed response fails only its own request.** navi used to close the
  connection, and with it every other request on it, for an uppercase field name, a second
  `:status`, a body that is longer than its `Content-Length` and the like. Now the stream
  is reset and its caller gets an `IOError`, as over HTTP/2 (#651).
- **HTTP/3: errors have the documented types.** A connection that ends before a response has
  begun raises `KeepAliveRaceError`, and one that ends later, a reset stream and a malformed
  response an `IOError`, as over HTTP/1.1 and HTTP/2. `QuicError` is an `IOError` now. The
  guide lists them (#652).
- **HTTP/3: a response field with a NUL, CR or LF in its value, or with a blank in its name,
  is an error.** It was dropped without a word. A value with another control character or
  with blanks around it is delivered as it is, as over HTTP/2; it was dropped too (#653).
- **HTTP/3: a server that resets its control stream or a QPACK stream ends the connection**,
  with `H3_CLOSED_CRITICAL_STREAM`, as RFC 9114 demands. navi ignored it. For this and other
  violations the server is now told the reason instead of `H3_NO_ERROR` (#654).
- **HTTP/3: a server may end a stream of its own within the type of the stream**, as RFC 9114
  allows. navi closed the connection for it (#654).
- **asyncdispatch and chronos: `stream()` says why it failed.** The first read after an
  HTTP/3 stream was reset raised "stream already drained or closed", and so did an upload
  that failed after the response had been read (#655).
- **sync: every read of a failed HTTP/3 `stream()` raises the same error.** The second one
  raised one of another type (#656).
- **HTTP/3: a response field with a value over 64 KiB or a name over 256 bytes no longer
  closes the connection.** nghttp3 cannot decode it, so its request raises
  `HeaderTooLargeError`, and the others go on (#657).
- **HTTP/3: a response over `maxResponseBytes` always raises `ResponseTooLargeError`**, also
  if the server resets the stream at the same moment, which raised `IOError`. Nor is a request
  sent again any more if its response had too large a head and a GOAWAY followed (#694).
- **HTTP/3: a request no longer waits behind a body that has nothing to send.** When the
  server had refused the rest of a body, a request that was sent at the same moment on the
  same connection could stay behind for up to 100 ms (#693).
- **HTTP/3: a response field that is too large no longer takes along what came before it.**
  If the head and the body of a response were in the same packet as a trailer over 64 KiB,
  `stream()` raised `HeaderTooLargeError` at once, without the status and the body (#692).
- **HTTP/3: a POST with an `Idempotency-Key` is sent again when the connection ends without
  an answer**, as the guide says and as over HTTP/1.1 and HTTP/2, for `request()` and
  `stream()` (#658).
- **chronos: a timeout or a cancellation at the end of an HTTP/3 handshake no longer crashes
  the program.** chronos had already queued the callback of the socket when navi let go of
  the connection, and then ran it on memory that was free. navi now keeps the connection
  until that callback has run (#650).
- **sync: an HTTP/3 connection that fails no longer hangs the next request.** An error that
  came together with a response, or a part of one, was forgotten, and the next read or
  request waited for good if there was no timeout. The server may have executed that
  request. Every later use now raises the error, or goes out on a new connection. On all
  three native clients this includes a server that closes a stream HTTP/3 cannot do without
  (#548).
- **HTTP/3: a request no longer goes out on a connection that the server has dropped for
  being idle.** It failed after 10 s, and a POST could not be sent again. navi now looks at
  the idle timeout that both sides agreed on before it uses a connection again (#549).
- **The headers of a decoded body no longer call it encoded.** `stream()` and sinks decode a
  compressed body, but left the `Content-Encoding` and `Content-Length` of the encoded one in
  the headers, so whoever passed the response on, such as a gateway, sent plain bytes as
  gzip, and cut them. Both are now removed, as `Content-Encoding` is for buffered responses.
  `navi/js` did it for those too, since `fetch` leaves the headers alone. With `decompress`
  off, a sink over h2 on the async clients keeps them for the body of an `HttpError` (#661).
- **The body of a redirect, a digest challenge or a retried status is no longer decoded or
  collected**, with a sink or without. A few bytes could expand to any amount of memory
  there, and a body that was corrupt or over `maxResponseBytes` failed the request, although
  nobody gets to see it. `navi/js` does not wait for that of a retried status either (#662).
- **chronos: an upload whose server takes nothing more is a `TimeoutError` over TLS too.** It
  was reported as a truncated response, as if the server had closed the connection (#660).
- **asyncdispatch, chronos: closing the client ends an event stream that waits for its next
  event.** `next()` went on waiting, for good if there was no `idleTimeoutMs`. It now returns
  `none`. So it does on the sync client with `reconnect` off, which raised an error. An
  `sse()` that still waits for its answer ends at once too, with `ClientClosedError` (#663).
- **An event id with a blank at an end no longer stops an event stream for good.** Sent back
  as `Last-Event-ID` it made each reconnect over h2 and h3 a malformed request. The header
  now goes without the blanks. The application still sees the id as it came (#664).
- **A sink or body producer of the sync client can use the client.** It did not compile, as
  its calls were declared to raise any `Exception`. `request(GET, url, sink = ...)` no longer
  needs the headers and the body spelled out, and the first streaming example of the README
  compiles (#665).
- **`sse()` no longer takes `text/event-streamx` for an event stream**, a `retry:` that no
  `int` holds counts as the longest delay instead of being ignored, and a
  `ResponseTooLargeError` for a compressed body names the `maxResponseBytes` that was set
  (#666).
- **The open of a WebSocket over HTTP/3 always ends.** A server that never answered it held
  the call for good on asyncdispatch and chronos if only `timeouts.connect` or
  `timeouts.read` was set, and on the sync client with only `read`. The limit is `connect`
  or `total`, whichever is less, 30 s without any, and `read` bounds each wait for the
  server. It raises a `TimeoutError`, no longer a `QuicError`, and the sync client no longer
  ignores a `total` below `connect` (#550).
- **An HTTP/3 endpoint that takes connections but never answers is left alone for a while**,
  like one that cannot be reached, and requests go over h2 or h1. Each request used to try
  it again and fail. That includes one that resets or refuses every request. An endpoint
  that has answered before is forgiven one lost connection, and one that no longer
  answers is given up after a few requests (#551).
- **`Alt-Svc` is heeded on responses over HTTP/3.** `request()` ignored it there, so that a
  server could not withdraw or move HTTP/3; `stream()` did not. A connection that is open
  is given up as well: requests under way finish on it, new ones go elsewhere (#552).
- **sync: a WebSocket over HTTP/3 no longer hangs when its connection fails while it is
  opened.** A `receive` without a timeout waited for good (#568).
- **sync: opening one WebSocket over HTTP/3 after the other no longer costs memory each
  time.** Nim keeps the memory of a thread that has ended, about 85 KB for each socket. The
  threads are used again now, so there are as many as WebSockets were ever open at once.
  Messages that nobody received are freed as well. Closing such a WebSocket could also
  crash, on Windows in particular, as it freed memory of the thread that had just ended:
  the threads share none of Nim's memory any more. A child process after a `fork` starts
  threads of its own (#569).
- **A client that is dropped without `close()` no longer leaks.** Its TLS contexts, about
  900 KB for one that has made a request with the system's trust store, and its cached TLS
  sessions were never freed on any native client, and the asyncdispatch and chronos
  clients also left their idle connections open, http/1.1, h2 and h3. All of it now goes
  with the client, one from `extend` or in a reference cycle included. A stream or
  WebSocket that is still in use carries on. What is left for `close()`: the connections
  of an async client that is dropped in a thread whose event loop never runs again, or
  with `--mm:refc` (#589).
- **`--mm:refc`: a dropped client, stream or WebSocket no longer corrupts the heap.** The
  destructor allocated memory while the collector was freeing a reference cycle. On sync
  the connections are still closed. On asyncdispatch and chronos only `close` does that
  now with `--mm:refc`.
- **asyncdispatch, chronos: `idleConnTimeout` closes connections on time.** They were closed
  when the next request came, so a client that went quiet kept its sockets, and the
  server's, for good. It now also holds for the shared h2 and h3 connections, which it did
  not cover at all. The sync client still closes them with the next request, to whichever
  origin, and no longer reuses an h3 connection beyond the limit either (#590).
- **asyncdispatch, chronos: what arrives over HTTP/2 together with a reset is no longer
  lost.** When a server sent the last of its data and an RST_STREAM in one flight, the data
  was thrown away, and `stream()`, `sse()` or `websocket()` could raise although the
  response had begun. The data is now handed out first and the error raised after it, as on
  the sync client, over h1 and over h3 (#591).
- **A WebSocket refuses to send what the server has to refuse.** `send` and `write` raise
  `ValueError` for text that is not UTF-8 (send it with `binary = true`), `close` for a reason
  that is over 123 bytes or not UTF-8 and for every code but 1000 to 1003, 1007 to 1014 and
  3000 to 4999, and `ping` for more than 125 bytes. All of that went out, and the server ended
  the connection.
- **Text from the server that is not UTF-8 closes a WebSocket with 1007**
  (`closeInvalidPayload`), no longer with 1002.
- **A streamed WebSocket message that is cut off raises.** When the connection was lost or
  closed between two fragments, `reader.each` ended as if the message were complete, so half a
  file was stored without an error. `each` and `readChunk` now raise `IOError`, and
  `reader.closeCode` still has the code.
- **async: a WebSocket over h2 or h3 ends like one over http/1.1.** A connection that was lost
  or reset raised an `IOError` that named an h2 or QUIC detail, where `receive` now returns
  `wmClose` with code 1006. When `timeouts.read` had passed over h2 it raised an `IOError` as
  well, now `TimeoutError`.
- **Two WebSocket messages no longer mix.** A `send` while a `ws.stream(writer)` block was
  open put a whole message between two fragments of another. Both calls reported success, and
  the server failed the connection with 1002. `send` and a second `stream(writer)` now raise
  `WsBusyError`, an `IOError`, until the block ends, from inside it and from other tasks. Two
  `write`s that were not awaited one by one also started a message each.
- **`return` and `break` in a `ws.stream(writer)` block finish the message.** It was left
  open, so the next `send` broke the connection, and `navi/js` did not send it at all. If the
  message cannot be finished the connection is closed, and the next `send` or `receive` raises.
- `closeCode` of a `ws.stream()` reader is 1002 after a new message in the middle of another
  too, where it stayed 0.
- `navi/js`: a `write` after its `ws.stream(writer)` block raises `IOError`. It was lost.
- **`ws.stream(writer):` compiles whatever the WebSocket is called.** With a variable of any
  other name than `ws` it was an error about an undeclared field, on all four clients, and
  so was `streamBinary`.
- **The WebSocket handshake over http/1.1 passes over a 100 or 103**, which it took for the
  server's refusal. Over h2 and h3 it always has.
- **A WebSocket handshake that selects what you did not offer fails**, as RFC 6455 demands:
  an extension or subprotocol that is not in your headers, or two subprotocols. It raises
  `WsHandshakeError`.
- **`websocket()` resolves a relative URL against `prefixUrl`**, on all four clients.
- **sync: a WebSocket over h2 whose handshake answer also ends the tunnel no longer hangs.**
  `receive` waited for good for an end that had already come. It now reports 1006 at once,
  as the async clients do.
- **async: a WebSocket `send` over h2 no longer fails because the server resets the stream
  behind it.** It raised an `IOError` if the reset was seen before the end of its own write,
  though all of the message went out. What had arrived ahead of the reset was dropped as
  well; `receive` now returns it, and then 1006.
- **sync: a WebSocket `send` over h2 that the server's reset cuts off raises `IOError`.** It
  returned as if the message had been sent, and so did every later `send`.
- **A WebSocket frame over 64 MiB can be received.** It used to fail the connection whatever
  `maxMessageBytes` was, and `ws.stream()` as well, while the documentation called the default
  unlimited. A `maxMessageBytes` above 64 MiB now holds for a single frame too, and
  `ws.stream()` takes frames of any size: one over 64 KiB comes in chunks of at most that, as
  it arrives, and is no longer held in memory. Without `maxMessageBytes`, `receive` still
  refuses such a frame, now with `WsMessageTooLarge`.
- **A redirect that drops the request body drops its header fields as well.** A 303, or a
  301 or 302 to a `POST`, went on as a `GET` with the `Content-Type` of the body, and with
  the `Content-Length` if the caller had set one, so the server waited for a body.
- **A `HEAD` that is answered by a 303 stays a `HEAD`**, instead of becoming a `GET` that
  fetches the body.
- **Digest: more challenges are answered.** One behind another on the same line
  (`Basic realm="x", Digest ...`), one with escaped quotes or with spaces around `=`, and
  one for a `-sess` algorithm without `qop`, for which the client nonce was never sent (#541).
- **A logout deletes its cookie whatever form the date has.** navi only knew four exact
  formats, so `Expires=Thu, 01-Jan-70 00:00:01 GMT`, a day without a leading zero, `UTC`
  or a missing zone was ignored: the cookie stayed, as a session cookie, and was sent
  on. Dates in cookies are now read as RFC 6265 5.1.1 says. A `Max-Age` too far below
  zero for an integer also deletes the cookie (#536).
- **A `prefixUrl` with a query works.** The target was put behind the query:
  `https://h/v1?k=1` and `users` made `https://h/v1?k=1/users`. The query now goes with
  every request, in front of the target's own: `https://h/v1/users?k=1` (#542).
- **sync: `timeouts.total` and `timeouts.attempt` cover all redirect hops together.** They
  began again with every hop, so a server that redirects slowly could hold a call for 21
  times the limit. The answer to a digest challenge, the redirect rounds of `parallel()`,
  each `next()` of a middleware, and the requests of a `parallel()` with middleware got a
  new budget in the same way. Now there is one deadline per call and one per attempt, as on
  the async clients (#533).
- **`timeouts.attempt` bounds a `stream()`.** It was ignored there, so a server that did not
  answer could hold the call for ever. A stream is one attempt: the smaller of `attempt`
  and `total` now bounds it, from the connect to the end of the body. If you set `attempt`
  on a client that also streams long downloads, give those a client of their own. An SSE
  stream ignores `attempt`, as it does `total` (#534).
- **js: a retry sends the cookies of the answer before it.** It repeated the `Cookie` header
  of the first try, so a cookie set along with a 503 was missing.
- **A timeout of `low(int)`, and an SSE `retry:` near `high(int)`, end nothing.** The first
  was an `OverflowDefect` on the sync client. A negative timeout now means 0, no limit, and
  a reconnect delay is cut to about 24 days, so that a server's `retry:` with a
  `maxRetryMs` as large cannot overflow the timer (#540).
- **Digest: a redirect on the same origin is answered as well.** The next request repeated
  the answer for the path before it, which no server accepts, and the new challenge was not
  answered, so the call ended with a 401. It gets an answer of its own now, for `request()`
  and `stream()`; none goes to another origin.
- **chronos: a timeout or cancellation is no longer lost while a connection closes.** One
  that expired as a plain http `stream()` closed the connection of a redirect hop did
  nothing: the call went on through the remaining hops, past its limit.
- **Digest: a cookie that the challenge sets goes with the answer.** `stream()` sent the
  cookies of the first try again, so a server that keeps its nonce in a session refused it.
- **sync: `parallel()` answers digest challenges.** Without middleware it returned the 401,
  though `config.auth` had the credentials.
- **async: a retry is planned with what middleware left of `timeouts.total`.** Its backoff
  was measured against the whole limit, so that the call ended with a `TimeoutError`
  instead of the last response.
- **A middleware that calls `next` again runs the whole rest of the chain again.** The second
  call skipped every middleware after the caller: with a retry step in front of `mw.cache`
  and `mw.rateLimit`, the second try went past both. On the async clients wait for one
  `next` before you call another.
- **sync: a retry in `parallel()` sends the cookies of the answer before it.** It repeated
  the `Cookie` header of the first try.
- **`retry.noReplay` holds whatever `retry.limit` is.** With the default limit of 2 a
  request whose connection broke before an answer was still sent up to three times. Now
  no error leads to another try, neither a broken connection nor an expired
  `timeouts.attempt`. Statuses are retried up to `retry.limit` as before (#538).
- **`api.config.proxy` and `api.config.unixSocket` set on a client take effect.** They were
  read by `newNavi` only: set later, even before the first request, they were ignored and
  the request went straight to the target. They now apply from the next request on, which
  never reuses a connection opened by another route, and an invalid proxy raises
  `ValueError` there. `navi/js` raises `ValueError` for either one, as `newNavi` does (#587).
- **A name server that does not answer no longer holds up a client.** The lookup of a host
  name blocked for up to half a minute whatever the timeouts, and on asyncdispatch and
  chronos nothing else in the event loop ran meanwhile. Names are now looked up on threads,
  for HTTP/3 and proxies too, and `timeouts`, a cancel token and `close` end the wait. The
  README has the limits on their number. With `--threads:off` a lookup still blocks (#510).
- **A name that cannot be resolved raises `IOError` with the resolver's reason** on all
  native clients. The message used to start with an unrelated system error, such as
  "Operation now in progress".
- The sync client no longer connects for longer than `timeouts.total` when
  `timeouts.connect` is the larger one.
- **asyncdispatch: a connect that is given up closes its socket.** After a timeout, a
  cancelled token or `close`, a connect to an address that does not answer kept its file
  descriptor until the system gave up, for about two minutes. A client that kept trying
  such a host could run out of them (#509).
- **asyncdispatch on Linux: "no route to host" is a failed connect.** It was taken for
  success, so the request spun for a second and then failed as if the server might have
  acted on it, and the next address of the host had to wait for that (#508).
- **A failed connect says why** on the sync client and for a Unix socket, instead of
  "connection refused" for every reason.
- **A Unix socket path may be as long as the system allows.** On Linux the sync and
  asyncdispatch clients refused the longest one, of 107 bytes. On chronos a path that is
  too long was cut short, so navi dialled another socket; it now raises `ValueError`, as
  on the other two (#515).
- **A `verifyCallback` with a bug rejects the certificate.** An index out of bounds in it,
  which a server's certificate may provoke, ended the program on the sync and chronos
  clients. On asyncdispatch the request never ended: it connected again and again until
  there were no file descriptors left (#506).
- **chronos: `clearTlsSecrets` can be called in an `{.async.}` proc.** It was declared to
  raise any `Exception`, which chronos does not compile (#514).
- **https to a host with a trailing dot works.** The dot of `https://example.com./` went
  into SNI and was looked for in the certificate, so no server passed verification (#513).
- **A proxy may send interim replies before it opens the tunnel.** A `100 Continue` or
  another 1xx ahead of the 200 to a `CONNECT` was taken for a refusal (#512).
- **A space or another byte that a request line cannot carry is escaped in the target.**
  `/a b` went out as it was, and a server could read it as another path, or as the end of
  the line. It is now `/a%20b` in the request, a digest `uri`, the cookie path match, the
  HTTP cache and redirects. Existing `%XX` stay as they are (#511).
- **asyncdispatch: a stream of small TLS records no longer crawls beside busy transfers.**
  A read took one TLS record, and next to uploads or downloads each read costs a turn of
  the event loop. A server that flushes every SSE event by itself was therefore read at one
  event per turn. A read now takes up to 8 records that have already arrived. In the
  mixed h1 stress cell that is about 11,000 events/s instead of 1,500 to 2,000, while the
  uploads beside them get about 8% less.
- **`res.text` is valid UTF-8 whatever the server sends.** A lone UTF-16 surrogate, malformed
  UTF-8 and a non-ASCII byte in US-ASCII went through as they were; each is U+FFFD now, as
  in a browser. A `charset=` inside the quoted value of another parameter is no longer
  taken for the real one. A body in a charset that navi does not know is still returned as
  it is (#563).
- **SSE: an event from a server that ends its lines with CR arrives at once.** Each was held
  back until the next byte came, and the last one before the connection ended was lost (#556).
- **A raw `deflate` body no longer fails in `stream()` and sinks when its first byte arrives
  alone.** The choice between zlib and raw was made on whatever the first read held; it now
  waits for two bytes (#555).
- **A compressed body is decoded in steps of 64 KiB, as `stream()`, a sink or `sse()` takes
  it.** What one read brought in was expanded at once, so a few hundred bytes could take
  gigabytes of memory and stop the event loop for seconds. A step ends after 64 KiB of input
  as well, for a body that decodes to nothing. Limits and cancellation now apply
  between the steps, for a buffered body as well. On the sync client a `CancelToken` that a
  sink trips now ends the request, too. A sink gets a compressed HTTP/3 body in
  pieces, too (#553).
- **asyncdispatch, chronos: a buffered body is no longer copied on its way to the caller.** Each
  layer that a response passed through copied it, up to eleven times. With 200 MB that took
  several times the memory, and stopped the event loop for 50 ms to a second. What remains
  is the growth of the one buffer: use `stream()` or a sink for a large body (#553).
- **`stream()`, sinks and `sse()` undo every content coding of a response.** With a list, as
  in `Content-Encoding: gzip, br`, they delivered the encoded bytes, while a buffered call
  decoded them. Codings on header lines of their own were missed by both. More than five
  raise a `ValueError` (#554).
- **`maxResponseBytes` counts decoded bytes only, on every protocol.** HTTP/2 and HTTP/3
  held the encoded size against it as well, so a small body that got larger by compression,
  or a step of a stacked encoding, could fail there and pass on HTTP/1.1. A compressed body
  that goes on without decoding to anything raises a `ValueError` after 16 MiB (#564).
- **A `204` in answer to a reconnect ends an `sse()` stream**, as the standard has it:
  `next()` returns `none` instead of asking again and again (#564).
- **A second `readChunk()` while one is pending, or while a `drain()` runs, raises an
  `IOError`.** On HTTP/2 it took the place of the first, which then never returned (#564).
- **`close()` on an async `sse()` stream, its `cancel` token and `client.close()` end a
  pending `next()` at once.** One that waited to reconnect came back only when the delay was
  over, which the server chooses, up to `maxRetryMs` (#557).
- **Closing an async stream while another task reads from it no longer crashes, or passes for
  the end of the body.** `next()` crashed if `close()` came while it was reconnecting or
  if another `next()` overlapped. A `drain()` over HTTP/1.1 whose handle was closed ended
  without an error, as if the body were complete (#558).
- **An exception of your own from an async body producer or `trailersAtEnd` arrives as it is
  over HTTP/1.1.** It came out as an `IOError` there, so whether `except MyError` caught it
  depended on the negotiated protocol (#562).
- **Sync: a `stream()` handle may be closed or dropped by its own body producer, `trailersAtEnd`
  or sink.** The producer runs inside `readChunk`, which then went on with a connection that
  was gone and crashed over HTTP/2. After a close that read returns `""`. A handle that has
  ended lets go of the producer and all that it refers to. `close()` of a handle that is
  still `nil`, as in a producer that is asked before `stream()` has returned, does nothing
  (#559).
- **asyncdispatch: closing a connection under a read that waits for its turn no longer takes
  the bytes of another connection.** The read went on with the number of the closed socket,
  which the next connection of the process may have by then. That one lost the data and timed
  out or failed. It now raises an `IOError`; a write on Windows has the same check (#602).
- **A buffered response over 8 MiB arrives over HTTP/3.** The client granted no more window
  than that for it, so the request hung until a timeout.
- **An error from a body producer is reported as such over HTTP/3** when `request()` sends
  the body: it was a QUIC error, for which the request could be sent again without the
  part of the body that had been taken. `timeouts.attempt` is looked at after each chunk.
- **sync: a WebSocket over HTTP/3 whose messages piled up is read on at once.** When more
  than 256 chunks had arrived between two calls of `receive`, the rest was only fetched when
  something else happened on the connection, up to 15 s later, or `receive` timed out.
- **An idle HTTP/1.1 connection is reused only if it is quiet.** Bytes that a server sends
  beyond a response (a second response, a body in answer to a `HEAD`) could be taken for
  the answer to the next request on the connection. Such a connection is now closed. So
  is one that the server closed while it was idle, which means fewer re-sent requests, and
  fewer errors with `retry.noReplay`. A request with `Connection: close` also ends the
  connection if the server does not. See the README on what this cannot cover
  (vortex #432).
- **sync: `parallel()` no longer returns made-up responses.** When an h2 connection ended,
  sent a GOAWAY or reset a stream, the requests it left unanswered came back with status 0
  and an empty body, as if they had been answered. A body shorter than its
  `content-length` passed as complete, and `maxResponseBytes` was the one that the
  connection was opened with. Such a request is now sent again where that is safe, as for a
  single request: on a fresh connection if the pooled one was dead, or if the server says
  that it did not process it, else by the retry policy. If that does not help, `parallel()`
  raises its error. Errors were not retried at all before, over http/1.1 either.
  `timeouts.total` now covers a batch with several origins as a whole.
- **sync: an idle HTTP/2 or HTTP/3 connection that the server has closed, or given up with
  a GOAWAY, is not used for the next request.** A `POST` on one failed. navi now takes in
  what the server sent meanwhile before it uses the connection again, and answers its
  pings and SETTINGS.
- **A WebSocket send over HTTP/3 waits for the peer, as it does over h1 and h2.** It
  returned at once, whatever the peer did, so a peer that did not read made memory grow
  without limit, and neither `timeouts.read` nor `timeouts.total` could end a send. Both do
  now, and so does the end of the tunnel, with an `IOError`. Pings and pongs are not waited
  for, so `receive` goes on while a send is blocked. On asyncdispatch and chronos a
  `receive` over h3 now ends at `timeouts.read` too, which it ignored.
- **sync: a read that times out frees its 64 KiB buffer.** Nim does not free a string
  that a proc has assigned to `result` when it then raises, so every timed-out read lost
  one. Truncated compressed bodies, invalid Huffman strings in an h2 header and refused
  WebSocket headers leaked in the same way on all three native clients.
- **asyncdispatch, chronos: `timeouts.read` works over HTTP/3.** It had no effect there, so
  a request to a server that had gone silent took until `timeouts.total` or for ever. It
  runs only while the server is the one waited for, not while the request body is still
  being made or taken. On the sync client it was a limit on the whole of a buffered h3
  request, a slow upload included, and is now one on the server's silence as well.
- **asyncdispatch, chronos: an HTTP/3 connection whose server is leaving gets no new
  requests.** After a GOAWAY every request on it failed, or fell back to h2, until the
  server hung up. The next one now opens a new connection, and the old one is closed when
  the requests on it are done. The same goes for a connection on which not even an
  acknowledgement came before `timeouts.read`.
- **A request that an HTTP/3 server refused unprocessed is sent again**, over h2 or h1 and
  whatever its method: one reset with `H3_REQUEST_REJECTED`, or left out by a GOAWAY, which
  used to wait for an answer that never came. If it cannot be, because of `retry.noReplay`
  or a body that is already spent, it raises `UnprocessedError`, as over h2.
- **sync: `timeouts.total` bounds `stream()` with its redirects and its fallback from
  HTTP/3.** Every redirect or digest hop started with the whole budget, and so did the TCP
  connection that followed an h3 connection on which the server allowed no request.
- **asyncdispatch: a connect that was under way when the client was closed no longer
  leaks a TLS context** (about 850 KB), and no longer goes on to shake hands.
- **A request that outlives `close` closes its connection** instead of returning it to a
  pool that nobody empties again.
- **An error that ended a response, an event stream or a WebSocket is raised by every later
  read**, on all four clients. The next `readChunk` returned `""`, the next `next` `none`,
  as if the body had been complete; a `receive` could wait for good.
- **asyncdispatch, chronos: a WebSocket loses nothing to a `receive` that timed out or was
  cancelled**, and on http/1.1 `timeouts.read` no longer ends it. It goes on receiving while
  a large send is stuck, and answers pings without holding up the messages behind them.
- **A keepalive no longer ends a slow upload.** The answer to its ping is behind the data
  that the server has yet to take, over h2 (`timeouts.h2KeepAlive`) as on a WebSocket
  (`keepAlive`). While the server takes any, it counts as alive.
- **An upload that the server stops taking is reported as a write timeout** also when it
  happens while the response is read.
- **`bodySent` on asyncdispatch and chronos is true once the body has been written**, not
  once it was framed for h2, when it could still be waiting for a server that never took it.
- **sync: a TLS record that trickles in during an upload no longer renews
  `timeouts.read`** with every byte.
- **asyncdispatch, chronos: thousands of h2 uploads that wait for the server's window take
  next to no time.** What it cost to free their window grew with the square of their number.
- **A dropped `stream()` whose upload never began, as the server answered an `Expect` with a
  final status, closes its connection** although the producer refers to the handle.
- **sync: a `stream()` that fails on a new connection closes it.**
- **A host with very many addresses is tried on 16 of them** over TCP, as it was over QUIC.
- **A timeout near `high(int)` no longer raises an `OverflowDefect`.** All are cut to about
  24 days.
- **js: `ws.close(code)` always closes the connection.** With a code that the runtime does not
  let a script send, `closeGoingAway` for example, or a reason of more than 123 bytes, it
  raised something that is no `CatchableError` and left the connection open for good. Such a
  code is left out of the close frame now, and such a reason raises a `ValueError`, as on the
  native clients. `send` raises as soon as the peer has begun to close.
- **`clearTlsSecrets` works on a closed client that had HTTP/3 enabled.**
- **An answer that arrives after its request was reported as timed out or cancelled leaves
  no cookies behind** (asyncdispatch).
- **`ws.abort()` over h2 ends a pending `receive` or `send` with "connection closed"** and no
  longer says that the client was.
- **`navi/js`: a `CancelToken` ends the reading of a stream and an event stream**, not only
  their opening.
- **js: a date or a number that a server sends can no longer end the program.** A
  `Retry-After` date more than 25 days away, in the past included, and such an `Expires`
  with `mw.cache` raised a Defect, since an `int` has 32 bits there. On every client a
  `Retry-After` in seconds is now capped by `retry.maxDelay` however long it is; a very
  large one was ignored (#577).
- **js: errors of the runtime arrive as the documented exceptions.** These were no Nim
  exceptions, so `except CatchableError` did not catch them and Node ended the program:
  reading a 204, 205, 304 or HEAD response through `stream()` or a sink, which now has an
  empty body; `res.data` on a body that is not JSON, now a `JsonParsingError`; and
  `websocket()` with a URL that the runtime refuses, now a `ValueError`. A fragment in such a
  URL is dropped, as on the native clients. A bad URL or header of a request is a
  `ValueError` too, and is no longer retried (#578).
- **js: errors keep their type.** Those of `stream()`, `sse()` and `ws.receive` called
  themselves `CatchableError` (`e.name`), whatever they were. And one that was raised before
  the program had come to its `try`, as when several requests run at once and are awaited
  one by one, arrived as a plain JavaScript error that no typed `except` catches (#583).
- **js: bodies and header values are byte exact.** `res.body` held three other bytes for each
  one that is no valid UTF-8, so images, archives and Latin-1 text were destroyed, and a byte
  order mark was dropped. Header values were converted from and to UTF-8. All large bodies
  are read faster, those of `stream()` about eight times. `ws.send` raises a `ValueError` for
  text that is not UTF-8 instead of sending something else (#579).
- **js: `maxResponseBytes` bounds a buffered response.** The body was read to its end first,
  however large, until Node was out of memory. The request now ends at the cap, or at the
  head if that announces more, and is not retried. An error raised by a response sink frees
  the connection as well (#582).
- **js: `timeouts.total` is one limit for the whole call, and raises `TimeoutError`.** It
  applied to each attempt alone, so a request with retries took several times as long, and
  not at all to the backoff between them, to middleware, producers and `websocket()`. What
  it raised was an `IOError`. `timeouts.attempt` raises `TimeoutError` as well, and also
  bounds a `stream()`. If no time is left for the wait before another try, the last answer
  is returned at once, as on the native clients (#581).
- **js: `cancel()` ends a request wherever it is.** Once the head of the response had
  arrived, a stalled body went on for ever, and a backoff ran to its end first (#580).
- **js: event streams send the cookies of the client's jar**, and keep those they are given.
- **js: a silent server no longer holds an event stream for ever.** `sse()` has the
  `idleTimeoutMs` of the native clients, 45 s by default, for its opening and each read.
  `events.close()` and `cancel()` end the wait for a reconnect at once, not after it (#585).
- **js: `api.close()` is final.** It did nothing. A request that still has to be sent, be it a
  new one, a retry or the next hop of a redirect, now raises `ClientClosedError`, and one that
  the server already has goes on to its end. A `stream()` ends
  with that error (#616), and event streams end. An open WebSocket carries on.
  A second `events.next()` or `ws.receive()` while one is waiting raises a
  `ValueError`; it left the first one waiting for ever (#585).
- **js: off a browser navi follows redirects itself**, as on the native clients. The
  runtime did, which lost every cookie that a redirect set, so a login failed, sent cookies
  on to paths they are not for, and ignored `maxRedirects`. In a browser it still does. By
  the rule of the native clients a 301 or 302 now turns every method but `GET` and `HEAD`
  into a `GET`, where `fetch` does so for `POST` alone: `DELETE`, `PUT` and `PATCH` change
  with it (#584).
- **js: a web worker uses the cookie store of its browser.** navi took it for a runtime
  that has none.
- **js: Digest authentication works.** `digestAuth` did nothing, and the 401 was returned.
  navi now answers the challenge, with MD5 or SHA-256, for `request`, `stream()` and `sse()`.
  `import navi/js` needs the `checksums` package for this, which nimble installs with navi
  (#586).
- **js: cookies and credentials go by the host that the runtime dials.** navi and `fetch`
  read some URLs differently: of `http://evil.test\.good.test/`, as in a `Location`, `fetch`
  dials `evil.test`, but navi sent the cookies of `good.test` and stored for it what came
  back. navi now takes every URL as the runtime reads it.
- **js: a `stream()` or `sse()` handle that is dropped without a `close` is freed**, along
  with its connection. The client, and the `CancelToken`, held on to it.
- **js: more of the runtime's errors arrive as documented.** A `GET` or `HEAD` with a body,
  which `fetch` cannot send, raises a `ValueError`; it was retried as a failed connection.
  What a sink of `stream()` throws, a plain JavaScript error included, frees the connection.
- **LibreSSL: a root that the server also sends cross-signed by an old, weak root is
  accepted when both are trusted.** navi refused the connection for the old root's SHA-1
  signature or short key, though the new root needs neither. The trusted roots are now
  tried first, as in OpenSSL; if only the old root is trusted the chain is still refused.
- **Sends are bounded by the timeouts.** On the sync client nothing limited a write to a
  peer that had stopped reading, not even `timeouts.total`, so an upload or a WebSocket
  send could block for good. Now `timeouts.total` covers it, and on the sync,
  asyncdispatch and chronos clients `timeouts.read` ends a send once the peer has taken
  nothing for that long; one that reads slowly is not cut off. A WebSocket send is
  bounded by `timeouts.total` too, and ends the WebSocket when it times out.
- **chronos: `timeouts.total` and a `CancelToken` work on a pooled connection.** The
  cancellation of a GET or another idempotent request was taken for a stale connection:
  the request was sent again on a new one, with no limit left, and could hang for good.
- **sync: a request replayed after its pooled connection failed gets what is left of
  `timeouts.total`**, not the whole of it again.
- **sync: a WebSocket no longer stops receiving once `timeouts.total` has passed since it
  was opened.**
- **asyncdispatch: concurrent WebSocket sends go out one after the other.** A ping or a
  second send started while a large one was waiting failed over TLS.
- **asyncdispatch, chronos: an h2 upload is not cut off by `timeouts.read`** because the
  server has nothing to say while it is still reading the body.
- **asyncdispatch: a request that timed out or was cancelled is really over.** Its upload
  went on in the background: it kept the socket and the body in memory for as long as the
  server was silent, and could still complete, so a POST reported as timed out might have
  been carried out later. The connection is now closed, or the h2 stream reset, at that
  moment. This holds for streaming uploads, `stream()`, `sse()` and `websocket()` too, and
  a sink or body producer is not called again.
- **One request no longer takes others down with it while they share a connect.** On
  chronos, cancelling or timing out one of several requests that waited for the same h2
  or h3 connection failed all of them. The connect now goes on while anyone waits for it, and
  is given up with the last one.
- **asyncdispatch, chronos: giving up an h2 request no longer harms the others on its
  connection.** One given up while it was waiting to be written could still send part of
  its body, or a reset, on a stream it had never opened, which ends the connection for
  everyone, or take part of the send window with it. Nothing is framed now before it is
  its turn to be written.
- **asyncdispatch, chronos: a WebSocket over h2 keeps its bytes in order.** With several
  sends under way, or an automatic pong during a large one, frames could be written in
  the wrong order once the server's window was full, and the server read garbage.
- **asyncdispatch, chronos: `ws.send` over h2 raises when the connection ends before the
  message was written.** One that was still in line reported success.
- **asyncdispatch, chronos: an h2 server that shrinks its flow-control window during
  uploads no longer ends the connection.** Data that had been made ready for the old
  window was sent after the change had been acknowledged.
- **asyncdispatch, chronos: `close` on a client ends every h2 connection it opened.** One
  that took no new requests, after a refused stream or a GOAWAY, was left to finish the
  requests on it.
- **chronos: cancelling `ws.close()` closes the connection.** Over h2 and h3 it stayed
  open. The cancellation now also reaches the caller.
- **asyncdispatch, chronos: an exception raised by a body producer keeps its type over
  h2**, and an h2 body that was cut off by a GOAWAY is an error on all three native
  clients, not a complete response.
- **asyncdispatch, chronos: h2 requests that were waiting when their connection failed are
  sent again** on a new one, as nothing of them had been sent. They failed with a
  `RequestCancelledError` that nobody had asked for.
- **asyncdispatch, chronos: opening another h2 connection to an origin no longer cuts off
  requests on the one it replaces.** That one closes when they are done.
- **asyncdispatch: a connection that was closed by a timeout is not pooled again.** When
  the response arrived at the same moment, the next request got the closed connection.
- **asyncdispatch: a request given up while it waits for the server's stream limit lets go
  of its body at once**, not when another request ends.
- **chronos: a `stream()`, `sse()` or `websocket()` that opens just as its timeout or token
  fires is returned** instead of being lost with its connection open.
- **chronos: cancelling the future of a request that has a timeout or a token ends the
  request.** It went on in the background.
- **`drain` on a stream whose token was cancelled before closes the stream** when it raises,
  on every client.
- **A peer that takes data slowly but steadily is not mistaken for a stalled one** by
  `timeouts.read` on asyncdispatch and chronos, and on all three native clients the wait
  for the response starts when the peer has taken the upload, not when it was handed to
  the system (Linux and macOS).
- **asyncdispatch on Linux: an upload no longer hangs when the server finishes sending
  first.** If the server closed its side of the connection while the client was waiting to
  send more, as after an early answer, the client was never told that it could go on. The
  upload or WebSocket send then hung for good unless a timeout was set.
- **asyncdispatch on Windows: a read no longer stops because of a write beside it.** When
  a TLS upload or WebSocket send had to wait for the peer, a read waiting on the same
  connection, as on every h2 connection and WebSocket, was never told of data again: the
  download stood still, and with a silent application it hung for good.
- **asyncdispatch on Windows: closing a TLS connection no longer breaks another socket.**
  The end of a wait on the closed one could unregister whichever socket of the program had
  been given its number, which then failed with "Operation performed on a socket which has
  not been registered with the dispatcher yet".
- **asyncdispatch on Windows: a send that waits for a peer that has finished talking no
  longer keeps the event loop spinning.**
- **asyncdispatch: `timeouts.read` notices a dead WebSocket peer although the
  application keeps sending**, pings for example.
- **chronos: a send on a connection that the peer has reset fails** instead of
  reporting success.
- **After your own `close` of a WebSocket, `receive` raises an `IOError`**, on all four
  clients, also if a message had already arrived, and also if it was waiting at the time.
  It could return the message, report a close by the peer, or on `navi/js` never return.
- **A streamed WebSocket message no longer ends at a frame that carries nothing.** A server
  may send such a frame at any place in a message. `each` and `readChunk` took it for the
  end, so the message looked complete and the rest of it was lost.
- **asyncdispatch, chronos: `idleTimeoutMs` of an event stream counts the silence of the
  server only.** A handler that took longer than that, or anything else that held the event
  loop up, had the stream taken for dead, though events were waiting in the socket: they
  were lost, or the stream ended with a `TimeoutError`, also at its regular end.
- **sync: `timeouts.read` bounds a `receive` on a WebSocket with a longer `keepAlive`**,
  which made it ineffective.
- **sync: the `keepAlive` of a WebSocket no longer waits for good.** Anything that made the
  socket readable passed for data: over h2 a PING or another frame of the connection, over
  `wss` a part of a TLS record. The read that followed had no limit. A server that still
  answers for the connection while its WebSocket is dead is now noticed.
- **`navi/js`: a message over `maxMessageBytes` raises `WsMessageTooLarge`.** The runtime
  refused the close code 1009, and its error was raised instead. `ws.send` on a closed
  WebSocket now raises an `IOError`, as elsewhere, instead of dropping the message.
- **asyncdispatch, chronos: a long timeout costs no memory per message.** Every message of
  a WebSocket with `keepAlive`, and on chronos every request and read, left a small timer
  behind until its timeout would have been up. With thousands of messages a second and a
  timeout of minutes that was hundreds of thousands of them.
- **asyncdispatch, chronos: `ws.close()` does not wait for a send that the peer does not
  take.** After a second without progress the connection is closed.
- **A cancel token covers the body of a `stream()` and the life of an `sse()`**, which it
  ended only while they were being opened; a cancelled event stream never returned.
- **`drain` on a stream whose `timeouts.total` has passed times out** instead of reading
  on without a limit, and a `stream()` that fails to open closes its connection.
- **chronos: a cancelled h2 request gives its stream back at once.** It counted against
  the server's limit until the server sent something, and for good if it was cancelled
  while waiting for the response headers.
- **asyncdispatch, chronos: a stream that the server resets no longer ends the other
  requests on its HTTP/3 connection**, and neither does reaching the server's stream limit.
- **asyncdispatch, chronos: `drain` over HTTP/3 ends at `timeouts.total` or a cancelled
  token while its sink is busy**, as over h1 and h2.
- **asyncdispatch, chronos: an idle event stream over HTTP/3 reconnects.** The read that
  `idleTimeoutMs` gave up on was never woken, so `next` hung.
- **asyncdispatch, chronos: a body of more than 2 GiB can be sent over TLS.** Its length
  did not fit the C int that OpenSSL takes: the first crashed with a `RangeDefect`, the
  second failed the request.
- **http targets through an authenticating HTTP proxy work.** The credentials in the
  proxy URL were sent only with a `CONNECT`, so every http request got a 407 (#483).
- **Reused proxy connections keep the absolute request form.** On asyncdispatch and
  chronos the second http request on a pooled connection to a proxy, and on sync every
  request of `parallel()`, asked the proxy for a bare path (#483).
- **`ws://` through an HTTP proxy uses a `CONNECT` tunnel**, as RFC 6455 4.1 requires,
  instead of sending the handshake to the proxy itself (#483).
- **Pooled connections are kept apart by proxy**, including its scheme and credentials,
  so a client never reuses a connection made for another route (#483).
- **sync: a TLS record that trickles in can no longer outlast a read or total
  timeout.** Each byte restarted the socket timeout, so a peer sending one every few
  hundred milliseconds held the read for as long as it liked (#483).
- **sync: a proxy host with several addresses is raced like an origin's**, and an
  address whose handshake or tunnel fails is followed by the next one (#483).
- **chronos without `-d:ssl` tunnels through a SOCKS5 proxy** instead of sending the
  request to it as if it were the origin (#483).
- **IPv6 literals are bracketed** in a `CONNECT` request, in the h2 `:authority` and in
  a WebSocket `Host` header. A proxy's status line has its control characters replaced
  before it goes into an error message (#483).
- **HTTP/3 tries every address of a host.** The QUIC client used the first address it
  could open a socket to, which on UDP says nothing about whether anything answers, so a
  dead first address cost the whole connect budget and the fallback to h2. The three
  native clients now race the addresses as they do for TCP (families alternating, the
  next one after 250 ms or once nothing is in flight) inside the one connect budget, on
  fresh QUIC and TLS state each. A refused port also ends the attempt at once on
  asyncdispatch and chronos instead of at the deadline. A certificate rejection is
  reported even if another address fails later or the budget runs out (#484).
- **An HTTP/3 server is told why its certificate was refused.** The connection was closed
  with `NO_ERROR`; the `CONNECTION_CLOSE` now carries the TLS alert for the X509 error
  (`certificate_expired`, `unknown_ca`, `bad_certificate`, ...), `certificate_unknown`
  for a refused SPKI pin or verify callback, and OpenSSL's own alert when it refused the
  handshake (#484).
- **HTTP/3 connect limits.** A certificate rejection is reported within 2 s of the last
  attempt starting instead of after the whole connect budget when another address stays
  silent. At most 16 addresses of an endpoint are tried, with one descriptor each instead
  of three, which child processes no longer inherit. A timeout near `high(int)` no longer
  raises `OverflowDefect` (#484).
- **A refused SPKI pin or verify callback makes navi back off from the h3 endpoint**, as
  other h3 connect failures do. The request that met it still raises; the next ones go
  over h2/h1, which checks the pins too, instead of repeating the QUIC handshake (#484).
- **HTTP/3 leaves time for the fallback.** With only `timeouts.total` or
  `timeouts.attempt` set, a network that drops UDP used up the whole budget, or 30 s on
  the sync client whatever `timeouts.attempt` said; the QUIC handshake now gets half of
  it. On the sync client the handshake, the request and the fallback share one budget,
  and `stream()` over h3 honours `timeouts.read` and `timeouts.total`, which it ignored
  (#484).
- **HTTP/3 socket errors are treated alike on all clients.** Before the server has
  answered, an error that is not transient (unreachable, EPERM, EMSGSIZE) ends the
  attempt at once, on asyncdispatch and chronos too; afterwards none does, so an ICMP
  error can no longer break a handshake in progress, or an open sync connection (#484).
- **sync WebSocket over h3: one budget for the whole open.** The wait for SETTINGS and
  the CONNECT response started a second one, and could overrun it by up to 15 s. A server
  that resets the CONNECT stream or closes is noticed at once. On all clients, a stream
  the server resets while navi's side is still open now ends instead of hanging (#484).
- **HTTP/3 requests name the origin in `:authority`.** They carried the port of the
  Alt-Svc alternative instead of the origin's, and an IPv6 literal without brackets.
- **The HTTP cache middleware respects repeated headers.** A `Vary` on a request header
  with several values looked at the first only, and could serve the answer to another
  request; a 304 with a repeated header kept only its last value (vortex #432).
- **A refused WebSocket over HTTP/2 reports its status on the sync client** also when the
  refusal ends the stream at once, as it usually does. It was "tunnel closed before it
  opened" (vortex #432).
- HTTP/3: what a server sent before it closed the connection is delivered, however late
  it is read. The asyncdispatch and chronos clients dropped the unread rest of a response,
  its trailers, or a WebSocket's last messages and close frame; the sync WebSocket lost
  what came with the close. A `request()` whose answer arrived together with the close
  could crash the process on the asyncdispatch client (vortex #431).
- WebSocket: a ping or pong that cannot be sent, as the server has closed the connection,
  no longer raises from `receive` and hides the messages that had arrived before it. Over
  HTTP/2, neither does a window update (vortex #431).
- **One `CancelToken` cancels every request it was given to.** With several in flight at
  once on an async client only the last to start was aborted. On `navi/js` a token
  tripped while `stream()` collects its body now keeps the request from being sent.
- **`sse()` sends its `body`.** The parameter was there, but the sync, asyncdispatch and
  chronos clients left it out of the request. It now goes with the first connection and
  with every reconnect.
- **A complete response is returned even when it came before the server had the whole
  body**, by `request()` as by `stream()`, over http/1.1 and h2 on the sync, asyncdispatch
  and chronos clients. `request()` used to read nothing until its body was out (http/1.1,
  and h2 on the sync client), so a server that sent a 413 or a 401 and then closed, or
  just stopped reading, made it fail or wait for a timeout. The response is now read while
  a body of more than 16 KiB goes out. Once it is complete the rest of the body is not
  sent, a producer is not asked for more, and an http/1.1 connection is not used again.
  A response that is cut short is still an error, and nothing is sent a second time for
  it. A server that closes with some of the body unread resets the connection, and what
  had not arrived by then is lost.
- **`request()` sends what an async producer has made while it works on the next chunk**
  (http/1.1). Small chunks are still collected into one write if they come at once, but no
  longer held back over a pause.
- **An h2 upload whose producer is waiting returns as soon as the server has answered,
  reset the stream or closed the connection**, instead of after the next chunk.
- **A resolved address can no longer be another thread's (macOS, and Linux on musl).** The
  IPv4 addresses to connect to went through a static buffer that every thread of the
  process shares there. If another thread formatted an address at that moment, which any
  `accept` does, the sync and asyncdispatch clients failed with "nodename nor servname
  provided" or connected to the wrong address.
- **`ws.close` over HTTP/3 sends its close frame** on the asyncdispatch and chronos
  clients. The connection was closed before the frame was on the wire, so the server
  saw an abnormal end (1006) instead of the code and reason.
- **A request header given several times is sent several times.** `initHeaders({"x":
  "1", "x": "2"})` passed to a request reached the server as `x: 2` only, on every
  backend and protocol.
- **A rejected certificate is no longer reported as "connection refused".** When a
  host has several addresses (`localhost` is `127.0.0.1` and `::1`) and one of them
  answered with a certificate navi refused, the sync, asyncdispatch and chronos
  clients went on to the remaining addresses and raised the last one's connect error,
  so a possible interception looked like an outage. The certificate rejection is now
  the error raised when every address fails. Falling back to a later good address,
  timeouts and cancellation are unchanged (#481).
- **sync: `expectContinueMs` longer than `timeouts.total` no longer sends the body
  at the deadline.** When the wait for `100 Continue` was cut short by the total
  deadline and the poll woke a few milliseconds early (seen on Windows), the client
  took it for the gate expiring and sent the body instead of raising
  `TimeoutError` (#481).
- **Dropping an undrained `stream()` handle on the async clients closes its connection.**
  The guard that does so captured the environment of the proc it was written in, the
  handle included, so it kept the handle alive until the cycle collector took both, and
  then ran with that environment already cleared: on asyncdispatch the process crashed.
- **A `stream()` that fails or times out leaves nothing behind.** An http/1.1 connection
  whose open failed was not closed on the async clients; an h2 stream whose wait for the
  headers was cancelled (chronos) kept its slot on the shared connection; and on
  asyncdispatch a body read given up by `timeouts.total` went on holding its connection.
- **`stream()` validates what it sends.** Like `request()`, it now refuses a CR, LF or NUL
  in the host, the target or a header with a `ValueError`.
- **A streamed http/1.1 body refuses a `Transfer-Encoding` that does not match it.** The
  body goes out chunked, but a caller's own `Transfer-Encoding` header was sent as it was.
  A value that does not end in `chunked` now raises `ValueError`, from `request()` and
  `stream()` alike.
- **`timeouts.total` and a `CancelToken` apply to a sync `stream()` over HTTP/3**, which
  had no bound once the connection was up.
- **macOS programs now load OpenSSL 3 instead of silently running on Apple's
  LibreSSL, with nothing in the program's own config.** `std/openssl` loads
  libssl/libcrypto by name, and on macOS no OpenSSL 3 is on dyld's search path
  (Homebrew's `openssl@3` is keg-only, `/opt/homebrew/lib` was never searched and
  modern dyld skips `/usr/local/lib`), so the name resolved into the dyld shared
  cache: `libssl.48` over `libcrypto.46` for the libssl calls and `libcrypto.41`
  for navi's direct libcrypto calls. A bare-name dlopen does search the
  executable's LC_RPATH entries, so the new `backend/ossl_rpath.nim`, imported by
  every module that reaches OpenSSL, records the Homebrew (`/opt/homebrew` and
  `/usr/local`, host CPU first) and MacPorts (`libexec/openssl3`) OpenSSL 3
  directories as rpaths, plus `$HOMEBREW_PREFIX` and a build-time
  `NAVI_OPENSSL_DIR` when set. Missing directories are skipped at run time, so a
  Mac without OpenSSL 3 keeps the LibreSSL fallback and a binary built on one Mac
  finds OpenSSL 3 on another. Only OpenSSL-only directories are used, since an
  rpath serves every bare-name dlopen in the process. `-d:naviNoOpenSSLRpath`
  opts out, and a build that links OpenSSL itself (`--dynlibOverride:ssl`) is
  left alone.
- **`-d:naviHttp3` binaries run without `LD_LIBRARY_PATH`.** The h3 link names
  OpenSSL, ngtcp2 and nghttp3 through pkg-config but recorded no run-time path, so
  a toolchain in a custom prefix (the interop image's `/opt/ossl`) was only found
  through `LD_LIBRARY_PATH`, and otherwise the distro's OpenSSL 3.0 was picked up
  without the 3.5 QUIC API. Their pkg-config library directories outside the
  system's own are now rpaths too, libssl first, so std/openssl and ngtcp2's
  crypto binding share one OpenSSL on Linux and macOS. On macOS navi's pkg-config
  calls also search the keg-only Homebrew/MacPorts OpenSSL 3 `pkgconfig`
  directories, so `brew install libngtcp2 libnghttp3` is enough, and a
  pkg-config failure is now a compile error naming the packages instead of
  pkg-config's advice pasted into the C compiler flags.
- **HTTP/3 builds on macOS.** The `-std=c++20` flag for `h3client.cpp` was a
  global `passC`, so it reached every generated C file; gcc only notes that, clang
  refuses to compile. It is now scoped to the one C++ file via
  `{.compile("h3client.cpp", "-std=c++20").}`, and the link no longer names
  `-lstdc++` on macOS (clang++ adds libc++ itself).
- **Optional OpenSSL entry points resolve when the program links OpenSSL
  itself** (`--dynlibOverride:ssl` with `-d:sslVersion=3`; without the define,
  std/openssl references the 1.1 name `SSL_get_peer_certificate`, which OpenSSL 3
  only has as a macro, so the link fails, as before). `openssl_ctx` looked up
  `SSL_set1_host`, `SSL_set_hostflags`, `SSL_get0_param`,
  `X509_VERIFY_PARAM_set1_ip_asc` and `OPENSSL_sk_pop_free` by
  re-opening libssl/libcrypto by name, which under `--dynlibOverride` finds
  nothing on macOS, so pre-handshake identity binding silently fell back to the
  post-handshake check and a PKCS#12 CA stack leaked once. Those builds now look
  them up in the process image (`loadLib()`).
- **HTTP/1.1: the head of a response is checked as strictly as its framing.** The version has to
  be `HTTP/1.x` and the status 100 to 999; a header line without a colon or with a name that
  is no token is an error, and only blanks and tabs are trimmed from a value. What cannot be
  an HTTP/1.1 response, such as a server that speaks HTTP/2 or ends its lines with a bare
  LF, fails at once instead of hanging until a timeout.
- **A request header, trailer or WebSocket header whose name is no token raises a
  `ValueError`.** An empty name, `Q ` or `Q:Q` was sent as it was (#525).
- **A request is not sent again behind the caller's back once its response has begun.** On a
  pooled HTTP/1.1 connection a GET whose answer broke off in the middle, or after an interim
  response, was sent a second time even with `retry.limit = 0`. Over HTTP/3 it went on to h2
  or h1. It fails with the error now, and `retry.limit` alone decides on another attempt
  (#526).
- **A request that times out on a pooled HTTP/1.1 connection is not sent a second time.** After
  `timeouts.read` a GET went out again on a new connection, even with `retry.limit = 0`, so
  a slow server got twice the load and the caller waited twice as long. It raises
  `TimeoutError` now, and `retry.limit` decides on another attempt. The same goes for the
  sync client's HTTP/2 connections (#561).
- **asyncdispatch, chronos: a malformed answer to `Expect: 100-continue` raises its error.** The
  request hung for good, or until a timeout that hid the reason (#521).
- **A cleartext response cut short by a reset is an error.** Without a `Content-Length` or
  chunked framing it came back as a complete 200 with whatever had arrived. A plain close
  still ends such a body, as HTTP/1.1 has it. A server that closes while part of the
  request is unread resets the connection, so that is an `IOError` too (#522).
- **sync, asyncdispatch: a pooled TLS connection that the server drops without a close_notify is a
  stale one.** With OpenSSL 3 a request that met it failed with "TLS read failed", where it
  is sent again if that is safe, and raises a `KeepAliveRaceError` otherwise (#524).
- **`request()` leaves the headers of a response without content as they came.** A HEAD or a
  304 for a compressed resource lost its `Content-Encoding` and had its `Content-Length` set
  to 0 (#523).
- **HTTP/2 works with a server that wants a smaller HPACK table.** One that sends a
  `SETTINGS_HEADER_TABLE_SIZE` below 4096, 0 for example, could end the connection with a
  COMPRESSION_ERROR at every second request, because navi did not confirm the size (#527).
- **Content where a response can have none is ignored over HTTP/2.** What a server sent after a
  HEAD, a 204 or a 304 was in `body` and went to the `sink`. (Over HTTP/3 it was an error
  before, and still is.) (#529).
- **asyncdispatch, chronos: after a `timeouts.attempt` the retry gets another HTTP/2 or HTTP/3
  connection.** A server that still answered PINGs but no requests got every retry, and all
  later requests to its origin. They share one new connection now, as the documentation said,
  and what is under way on the old one can finish (#528).
- **asyncdispatch, chronos: an HTTP/2 connection that its server retires leaves no memory
  behind.** navi still wrote to it after hanging up, and Nim keeps the error of each such write,
  some 100 bytes, or 2 KB with stack traces.
- **Requests that give up while `mw.rateLimit` holds them no longer use up its budget**
  (#547). Under a `timeouts.total` shorter than the queue, nearly every later request timed
  out too. They now wait in order of arrival, and only a request that is sent takes a
  token. The first in the queue raises `TimeoutError` at once if its token comes too late.
  On the sync client and `navi/js` the wait counts against `timeouts.total`, too.
  `mw.concurrencyLimit` could run more requests than its limit when one was given up, or
  one that came at the right moment overtook the queue.
- **`mw.cache` no longer returns outdated responses** (#546). A PUT, POST, PATCH or DELETE
  that succeeds, or that ends with no answer or before one is taken (a timeout, a cancel), drops what is stored for its URL and for those
  it was redirected to. An `HttpError` from a request that a middleware makes on its own
  is no longer taken for the answer, and stored. `Age` and `Date` count toward the age.
  `Cache-Control` on a request is honored: `no-cache`, `max-age`, `min-fresh`, `max-stale`
  and `only-if-cached`, which gives a 504 on a miss. An error response replaces the stored
  one, a 304 without `Cache-Control` renews the entry for its old lifetime, and a hit
  carries an `Age` header. A stored error raises `HttpError` as one from the network does.
- **`mw.cache` works with a sink** (#588). A response that went to a sink was stored with
  an empty body, which the next request got as a good 200. It is not stored now, and a hit
  is given to the request's sink, with `res.body` empty and `bodyTruncated` set as for a
  response from the network, instead of ending up in `res.body`. So is the response of any
  middleware that does not call `next`. A sink that stops on a body it gets in one call
  now sets `bodyTruncated`, too.
- **`mw.cache` leaves alone what it cannot answer.** A GET with a body got the answer to an
  earlier one with another body, and a request with its own condition (`If-None-Match` and
  the like) got one that ignored it. Both go to the server now.
- **An interim response other than `100 Continue` no longer releases a body that waits for
  it.** With `expectContinueMs` a `103 Early Hints` or a 102 sent the whole body to a server
  that was about to refuse it (#626).
- **A final status that comes right behind the `100 Continue` no longer withholds the
  body.** The server went on waiting for it, and the request hung (#628).
- **http/1.1: what a producer returns is sent before it is asked for more.** `request()`
  collected up to 16 KiB first, so with a slow producer the server got nothing for minutes,
  timed out, or was not heard when it refused the upload. That applied to the sync client,
  and to a sync producer on the others. Each chunk of such a producer is a write of its own
  now: return 16 KiB or more at a time when throughput matters (#627).
- **http/1.1: a response with both `Transfer-Encoding: identity` and a `Content-Length`
  ends its connection.** It is still read, by its length, but others may read it to the
  close, so nothing else is sent on that connection. `chunked, identity` is refused, like
  every coding that comes after `chunked` (#629).
- **A redirect, a digest challenge or a status that is retried no longer holds the request
  until its body has ended.** One that never did used up `timeouts.total`, or hung without
  one, on the sync, asyncdispatch and chronos clients, over http/1.1, h2 and HTTP/3, also in
  `parallel`; `stream()` and `navi/js` did not wait. The body, which nobody gets to see, is
  now read for 250 ms and 32 KiB at most, so that the connection can be used again. Then
  the connection (http/1.1) or the stream is dropped (#631).
- `navi/js`: a `Content-Length` of the caller's is ignored, as documented. Node waited for
  ever for the rest of the body if it was too small, and failed if it was too large (#608).
- `navi/js`: a request body took some 65 times its size in memory, enough for an upload of
  5 MB to end a small Node process. navi now makes one copy of it (#609).
- `navi/js`: Digest works in Chrome. The request waited for ever, because the browser keeps
  a 401 for its own login prompt where it sends its cookies along. A request that navi is to
  answer a Digest challenge of now goes without them; all others still have them (#610).
- `navi/js`: an exception in a `ws.stream(writer)` block or in the reader's `each` closes the
  WebSocket, as documented. It stayed open and kept a Node program running, and after a
  Defect the half message was sent (#611).
- `navi/js`: the `data` of a `wmClose` message is the reason that the peer gave. It was
  always empty (#612).
- `navi/js`: a request with a body from a producer is sent once, as on the native clients. It
  was sent again after a 503, for a 307 or 308 and for a Digest challenge; now you get that
  answer. A browser still follows a 307 by itself (#613).
- `navi/js`: an event stream or a WebSocket whose server sends without a pause gives timers
  and other requests their turn. They waited for up to 340 ms (#614).
- `navi/js` in a page: `//host/path` goes to that host, and not to the page's own server, and
  `websocket()` takes a relative URL, as the other calls do (#615).
- **A client, stream or WebSocket that leaves a `Table`, or is dropped with `reset`, is
  released, also if its type was named by `type T = navi.Navi` or
  `type T = typeof(newNavi())`.** For these Nim makes a copy of the type that `reset`, and so
  `del` and `clear` of a `Table`, does not destroy: the connections stayed open for the life
  of the process. (Nim still does so for a type taken from what a generic proc returns, as
  in `typeof(some(newNavi()).get)`: write `navi.Navi`.) In compiler messages and `$T` the
  types are called `NaviRef`, `WebSocketRef` and so on now (#659).
- **With `--mm:arc`, `timeouts.attempt` no longer leaks on HTTP/2 and HTTP/3.** On the
  asyncdispatch and chronos clients each request left 1 to 2 KB behind, and a client that
  was dropped without `close()` kept its connections open (#673).
- **asyncdispatch, chronos: an upload from an async producer is not sent again without its
  body.** That happened after a retried status, or a redirect that keeps the body, when a
  middleware had put a `Request` of its own in the place of the one it was given.
- **A `Defect` in a sink or a body producer ends the request as any other error does.** On
  the sync client, and for a sink on asyncdispatch, its connection stayed open for good,
  also after `close()`. A `Defect` in a producer on asyncdispatch came out of the event
  loop, and the request never ended. The caller now gets the `Defect` from the call. chronos
  still ends the program with it, as it does for every `Defect`. One in the sink of a
  WebSocket reader's `drain` closes the WebSocket (#672, #677).
- **The thread of a sync WebSocket over HTTP/3 ends with the WebSocket.** It stayed, idle,
  for the next one, so a program kept as many threads as it once had such WebSockets open
  (#678).
- **A server that hangs up while navi sends no longer raises `SIGPIPE`.** It ended a
  program that does not ignore the signal, such as one built with `-d:noSignalHandler`.
  navi leaves the program's signal handling alone: it sets the flag for its own sockets
  and writes, those of OpenSSL included (#674).
- **The docs say what a failed request costs with Nim 2.2.10 and an async client.** An
  answer that raises `HttpError` leaks its whole body to a compiler bug
  (nim-lang/Nim#23615), not just 1 to 3 KB. Use Nim 2.2.12, or set
  `throwHttpErrors = false`. The guide also says to join threads that use TLS before the
  program ends (#675).

### Changed
- **`retry.maxDelay = 0` means no wait.** 0 or less used to mean no limit, so a server
  could hold the client for 24 days with `Retry-After`. The default is still 10 s, now
  also for a `RetryPolicy` built by hand without a `maxDelay` (#630).
- **A closed native client opens no new connection.** A later request used to connect as
  if nothing had happened, on contexts that nobody freed. Now it raises
  `ClientClosedError` (an `IOError`, never retried), and on asyncdispatch and chronos so
  does a connect that is still under way, over TCP, TLS or QUIC, at once and without
  sending any request. An SSE stream ends instead of reconnecting. Connections already
  handed out, such as an open WebSocket or a request in progress on http/1.1, carry on.
- **asyncdispatch, chronos: `close` ends h2 and HTTP/3 requests in progress with
  `ClientClosedError`**, still an `IOError`.
- **`CancelToken`'s `armHook` and `disarmHook` are no longer exported.** They were an
  internal matter of the clients and never documented. `newCancelToken`, `cancel` and
  `cancelled` are unchanged.
- **`ResolvedProxy.noProxy` is a `seq[NoProxyEntry]`**, parsed once, instead of a
  `seq[string]`.
- **`NO_PROXY` understands ports, IPv6 addresses and CIDR blocks**, as curl and Go do:
  `host:port`, `::1`, `[::1]:8080`, `10.0.0.0/8`, `fd00::/8`. They used to match nothing,
  so those targets went through the proxy. Entries may also be separated by blanks, and
  an entry such as `0.0.1` no longer excludes the address `127.0.0.1`. One that makes no
  sense excludes nothing.
- **An IP address goes to a SOCKS5 proxy as an address** (types 1 and 4) instead of a
  domain name, which some proxies refuse.
- **A proxy setting navi cannot use raises `ValueError` when the client is built.** An
  unknown scheme used to mean a cleartext HTTP proxy, and a URL without a host, which
  included `proxy:8080`, silently meant no proxy at all. `host:port` is now an HTTP
  proxy, as in curl. The error names the setting and never quotes its value (#483).
- **`navi/js` refuses `config.proxy`** instead of ignoring it: `fetch` cannot be told
  which proxy to use (#483).
- **TLS errors say why the certificate was rejected.** On the sync, asyncdispatch and
  chronos clients a failed verification now includes `certificate verification failed:
  <OpenSSL's reason> (<X509 code>)`, for example `certificate has expired (10)`, as the
  HTTP/3 client already did; before, every cause was the same bare `TLS handshake
  failed`. The chronos message also names the host now. Exception types are
  unchanged (#481).
- **Intel macOS now has limited support.** Apple dropped Intel x86_64 in macOS
  Golden Gate, and Homebrew's Intel formulae build from source, which ran past
  the CI job budget, so CI tests macOS on Apple Silicon only. The `/usr/local`
  Homebrew prefix is still searched, but nothing verifies it. See TESTING.md.
- **EVP hardware digests are no longer Linux-only.** `evpdigest` also resolves
  `libcrypto.3.dylib` on macOS (never the unversioned name, which aborts) and the
  process image in builds that link libcrypto in; the `checksums` fallback stays
  everywhere else.
- **CI and every Docker image build from pinned inputs**: actions and Nim packages by
  commit, base images by digest, Python packages by hash, and the stress and benchmark
  images' OpenSSL, nghttp3 and ngtcp2 by the HTTP/3 interop image's commits. None of
  them needs nim-lang.org, and an install that silently did nothing now fails.
  `tests/packaging/pins.py` finds pins that are missing or disagree, commands that are not
  on a list of what may fetch, and tags that upstream has moved; it also moves the pins.
  How they are kept current is in TESTING.md (#486).
- **`navi/asyncdispatch` and `navi/chronos` no longer export `sleep`.** It clashed with the
  one of `std/os`, so a program that called `sleep` stopped compiling once it imported navi.
  In an async proc write `sleepAsync`, which both frameworks have (#676).

### Removed
- **The badssl.com checks** (`tests/interop/badssl.nim`, `nimble badssl`, and the
  `badssl TLS conformance` jobs in `ci.yml` and `windows.yml`). A required PR
  check that depends on a third-party site fails whenever that site is down. The
  self-hosted `TLS conformance` suite replaces them (#481).

### Added
- **`h2StreamWindow` and `h2ConnWindow` set the HTTP/2 receive windows**, which were fixed
  at 8 MiB per stream and 1 GiB per connection. These stay the defaults. A smaller stream
  window bounds what responses that nobody reads take up in memory (vortex #432).
- **`api.jar = nil` turns cookies off** on the native clients, for one that acts for
  several users, such as a proxy. It crashed before (vortex #432).
- **`retry.noReplay`** turns off the one re-send that `retry.limit` does not cover: that
  of an idempotent or keyed request whose pooled connection turned out to be closed. The
  error is raised instead, for `request()` and `stream()` on every protocol. The default
  is unchanged.
- **WebSocket handshake responses are visible** on the three native clients:
  `ws.headers`, `ws.protocol` (the subprotocol the server selected) and, when it
  refuses, `WsHandshakeError` with its `status` and `headers` (still an `IOError`).
  `ws.abort()` drops the connection without a close frame. A proxy needs all of them
  to relay a WebSocket faithfully (vortex #432).
- **`TLS conformance`, a self-hosted certificate-verification suite**
  (`tests/interop/tls_conformance.sh`, `nimble tlsConformance`), as CI jobs on Linux
  and Windows and a step of the macOS one. It covers what badssl.com did and more
  (not-yet-valid certificates, broken intermediates, wrong IP address, CONNECT, `wss`,
  redirects) on the sync, asyncdispatch and chronos clients instead of sync alone, and
  requires the exact X509 error plus a server that received no application data. A
  nightly job (`nimble tlsSabotage`) removes parts of navi's verification and requires
  the suite to notice (#481).
- **The last gaps in the certificate-verification tests are closed** (#485). The
  default trust store is now tested for acceptance on macOS too, on OpenSSL 3 and on
  Apple's LibreSSL, without touching a system file. The tests in which a later address
  stalls after a rejection now run on Windows. `TLS conformance` proves, on every
  backend and connect path, that the certificate is still checked after the handshake,
  and the nightly sabotage job removes each of the two checks on its own.
- **Certificate-verification cases for HTTP/3** (`tests/interop/http3/verify.sh`), in
  the `HTTP/3 interop` job (#481).
- **More of the existing TLS scripts run in CI.** A `TLS transport interop` job runs the
  CONNECT, SOCKS5, Unix socket, TLS stall and chronos `caFile` scripts, none of which ran
  on Linux before; `tls_pin.sh` now also runs on Windows; version and cipher pinning
  gained asyncdispatch legs. Under CI a script now fails, instead of skipping, when
  chronos is missing (#481).
- **CI installs Nim from the Nim project's builds on GitHub, pinned by SHA-256**
  (`.github/actions/setup-nim`), instead of an unverified download from nim-lang.org,
  whose outages failed every job (#481).
- **The nightly live-server check also runs on Windows**, and fails when no site
  answered or when a public certificate is rejected (#481).
- **`StreamResponse.trailers`** (cryo2010/nim-vortex#432): the trailer fields of a streamed
  response, available once its body has been read to the end, over h1, h2 and h3. Empty on
  `navi/js`, where `fetch` does not expose them.
- **`stream()` takes a request body, in full duplex** (cryo2010/nim-vortex#432):
  `api.stream.post(url, body = producer)` returns when the response headers arrive, and the
  upload goes on while the response is read, over h1, h2 and h3 on all three native
  clients. There is backpressure in both directions, an upload that fails or is given up
  always reaches the server as an aborted request, and a producer is never replayed.
  `trailers` and the late-bound `trailersAtEnd` (new type `TrailerProducer`) send request
  trailers, and `bodySent` tells whether the server was sent the whole body. `navi/js`
  buffers the body. See "Full duplex" in the README.
- **`macos` CI job**: on `macos-latest` the default suite, then the packaging
  check with `--h3 --expect-openssl3 --hardened`. The check builds consumers outside the tree and requires
  each to bind OpenSSL 3 with no `DYLD_*` set, each h3 consumer to map one
  libssl, and a hardened-runtime re-sign to fall back to LibreSSL rather than
  crash (asserted where SIP is on; the runners have it off, so CI checks that the
  signed binary starts). The Linux packaging and HTTP/3 legs pass
  `--expect-openssl3` too, and every packaging consumer now runs with the loader
  path variables unset.
- **`distros` CI job** (`tests/packaging/distro_smoke.sh`): Debian 12, Ubuntu
  22.04 and 24.04, Fedora 43 and latest (OpenSSL 4 by default, so it runs on
  `openssl3-libs`) and Alpine (musl) stock images build Nim from the
  release tarball and require consumers to bind the distro's OpenSSL 3 by name
  and complete an https GET; the Debian-family legs also remove libssl and
  require a clear load error.

## [0.11.0] - 2026-10-25

### Added
- **`NAVI_RUN_ID` in the stress harness: an isolation id for parallel runs,
  mirroring vortex's `VORTEX_RUN_ID`.** Every `nimble stress*` task now tags its
  image `navi-stress:<id>` (or `navi-stress-h3:<id>`) and names its container
  `navi-stress-<workload>-<id>`, so two runs launched at once no longer re-tag the
  shared `navi-stress` name under each other's running container (which then
  showed a bare image id and escaped `docker ps --filter ancestor=`), and a watcher
  can find a cell by name. The id defaults to the PID of the nim process running
  the task, so one `nimble stress` shares it across its six workloads, and is
  forwarded into the container's environment. It must be 1-64 characters of
  `[A-Za-z0-9_.-]` starting with a letter or digit, which a docker tag and a
  container name both accept, and is refused before any build otherwise. The plain
  `navi-stress` tag is still applied, so the next build stays a cache hit, and the
  per-run tag is removed when the run ends.
- **`NAVI_SERVER=hypercorn|vortex` in the stress harness: a native Nim h1/h2/h3
  origin beside the FastAPI/hypercorn + Caddy + aioquic default (#464).** Every
  workload (`requests`, `ws`, `sse`, `streamUpload`, `streamDownload`, `mixed`) can
  now be driven at a [vortex](https://github.com/cryo2010/nim-vortex) origin, which
  terminates h1, h2 and h3 on one port in one process, WebSocket included over both
  an h1 Upgrade and h2/h3 Extended CONNECT. It is an **additional** server
  dimension like `NAVI_PROTO` and `NAVI_CLIENT`, for when the question is navi's own
  throughput, h3 behaviour or fairness rather than interop: hypercorn stays the
  default and the interop reference, and the README says why a cell that passes only
  against vortex is not interop evidence. Two things the hypercorn layout cannot do
  come with it: the h3 cells no longer detour through Caddy (so they churn a real
  QUIC connect), and the ws slice of a `mixed` h3 cell finally shares a QUIC
  connection with the other four instead of dialling a separate aioquic port band,
  which is the interaction that cell exists for. `tests/stress/server/vortex_server.nim`
  is navi-owned and implements `server/app.py`'s contract exactly (SSE numbering and
  `Last-Event-ID` resume, the `{"sha1","size"}` upload reply, the index-stamped
  download with `x-sha1`, `/echo`'s JSON/form canonicalisation and per-request
  `x-want-encoding` codec, and the `/status`, `/redirect`, `/needs-auth` and cookie
  coverage routes), rather than reusing vortex's own stress server, whose route
  contract is a different client's. `NAVI_VORTEX_RUNTIME` (`sync`, `async`,
  `chronos`) and `NAVI_VORTEX_REF` (a pinned nim-vortex sha, so a vortex change
  cannot silently move navi's numbers) are Docker build-args, and `nimble` validates
  both before it builds anything (`NAVI_VORTEX_REF` must be a full 40-character sha,
  since a branch name would be baked into the layer cache and never move again).
  `NAVI_SERVER=hypercorn` runs are unchanged, down to the log shape. One side effect
  that is not vortex-only: `NAVI_SSE_DROP_EVERY` is now forwarded into the container,
  so it finally reaches the server. It was documented but never passed through, so
  until now setting it changed nothing on **either** server and every `sse` cell ran
  at the 1000-event default. Two costs are also not vortex-only: a hypercorn h3 or
  `all` run builds `Dockerfile.h3`, so it now pays the vortex install and compile
  layer (about 25 to 30 s on an otherwise cached image) and a build-time clone of
  nim-vortex, for a server it never starts.
- **A `mixed` stress workload (`nimble stressMixed`) that drives all five verified
  loops at one set of servers through the same clients and connections (#460).**
  Every soak so far ran one workload at one origin, so no cell could see an
  interaction between workloads; #444 was exactly that shape (a buffered upload
  parking an h2 connection's only reader while small `/echo` streams on the same
  connection waited). `mixed` builds `NAVI_CLIENT_COUNT` `Navi` instances once and
  shares them across the requests, ws, sse, streamUpload and streamDownload slices
  (js: four, since it cannot stream a request body), prints one report line with
  every slice's own numbers side by side, never summed, and ends with a banner per
  slice. Its h3 cell under hypercorn dials the aioquic ws origins on a separate port
  band (`NAVI_WS_H3_PORTBAND`); under `NAVI_SERVER=vortex` the ws slice shares the
  QUIC connection with the other four.
- **An opt-in `Expect: 100-continue` gate for HTTP/1.1 uploads (`expectContinueMs`).**
  Setting `config.expectContinueMs` (ms; `0`, the default, disables it) makes the h1
  send path put `Expect: 100-continue` on the request head and wait that long for the
  server's interim `100 Continue` before sending the body, so an upload an endpoint
  will refuse (413, 401, 403, ...) costs the head instead of the whole body and the
  producer is never pulled. If the server answers with a final status instead, the
  body is withheld and the connection is **not pooled** afterwards (a peer still
  waiting for that body would read the next request as it). If the server stays
  silent, the body is sent once the timeout lapses (RFC 9110 10.1.1), and a `100` that
  lands after that is discarded like any other interim. A `417 Expectation Failed` is
  surfaced as an ordinary response rather than silently retried without the header,
  since navi's streamed bodies are non-replayable by contract. The header is added to
  a local copy of the request inside the h1 send, so h2/h3 never carry it and a retry,
  redirect or digest replay does not inherit it; it is only ever sent on a request
  that actually has a body. Native clients only (`navi/js` leaves request framing to
  `fetch`) (#392).
- **A bounded `recvWithin` transport op on the three native clients.** A read that
  gives up after a deadline and leaves the connection usable, unlike the (terminal)
  per-read timeout. The sync client only polls readiness, so nothing is consumed on
  expiry; the asyncdispatch and chronos clients **park** the unfinished read on the
  connection and resume it from the next `recvSome`, so its bytes reach the next
  reader instead of being swallowed (asyncdispatch cannot cancel at all, and a
  cancelled chronos read can drop bytes it already took off the transport). This is
  what lets the `Expect: 100-continue` gate wait for the interim response and then
  carry on reading the same connection (#392).
- **`WsReader.closeCode`** on every client: the peer's close code once a
  streamed message ends in a close frame (1005 when the peer sent none, 1006 on a
  bodiless EOF). `closeAbnormal`, `closeProtocolError` and `closeNoStatus` are now
  re-exported by all four drivers, `navi/js` included, so cross-client code can name
  them without a per-client switch. On `navi/js` the code comes straight from the
  runtime's `CloseEvent`, which already reports 1005 and 1006 for those two cases,
  and `close()` now rejects the reserved 1005/1006/1015 while a frame would still be
  sent, exactly as the native clients do (#289, #396).
- **A `stream` namespace view: `api.stream.get(url)` opens a streaming download.**
  Streaming downloads now have the same two-layer shape as the rest of navi: a
  verb-named sugar over a full-control layer. `api.stream` returns a zero-cost view
  whose seven verb procs (`get`/`post`/`put`/`patch`/`delete`/`head`/`options`)
  open a streaming response, `api.stream.get(url)` (and `await api.stream.get(url)`
  on the async/js backends) mirroring `api.get(url)`. The verb-as-argument
  `api.stream(GET, url)` remains public as the full-control form, exactly as
  `request(verb, ...)` remains beside the verb helpers; the view is sugar over it
  and takes the same `headers`/`params`/`cancel` arguments.
- **A response `sink` on the buffered `request()` API (and every verb helper).**
  Passing `sink =` to `request`/`get`/`post`/`put`/`patch`/`delete`/`head`/`options`
  streams the response body to a caller callback instead of buffering it into
  `res.body`, while keeping the full policy layer (redirects, retries, digest,
  middleware, throw-on-non-2xx). Only the **final surfaced** response's body reaches
  the sink: redirect hops, digest 401 challenges, retried statuses, and (with
  `throwHttpErrors` on) thrown non-2xx bodies never do (the `HttpError` still carries
  its buffered body). A **bool** sink (`GatedBodySink`) returns `false` to stop the
  download early, in which case the request returns normally with the new
  `res.bodyTruncated == true` and `res.body == ""`; a **void** sink (`BodySink`)
  always continues. The sink is awaited on the async backends (backpressure) and
  synchronous on the sync backend; chunks are `string` on the native clients and
  `seq[byte]` on `navi/js`. A gzip/deflate/br/zstd body is decoded before delivery,
  the size cap is enforced through the sinked path, and trailers surface on a full
  drain (absent on an early stop). `HEAD`/`204`/`304` never call the sink. On a
  `-d:naviHttp3` build the h3 leg buffers the final body and delivers it in one call;
  the h1/h2 legs stream it incrementally. Passing no `sink` is unchanged (#369).
- **An async body producer arm for streamed uploads on the async backends.**
  `body` on `navi/asyncdispatch` and `navi/chronos` now accepts an async producer
  (`proc(): Future[string]`) alongside the synchronous `BodyProducer`: the engine
  `await`s each call, so producing a chunk can itself await. This enables piping a
  streaming download into a streaming upload in constant memory
  (`body = proc(): Future[string] {.async.} = return await src.readChunk()`), which
  the synchronous producer could not express (the engine called it inline). The
  producer streams as chunked transfer-encoding (h1) or DATA frames (h2), with
  trailers, identically to the sync producer, and is **not replayable** (sent once,
  never retried/redirected/digest-replayed). Two paths buffer instead of stream:
  h3 drains the producer before sending (its C-side body pull is synchronous), and
  `navi/js` does the same as `fetch` cannot stream a request body; both still await
  each chunk. The sync backend rejects an async producer at compile time (no event
  loop to await it). Its type lives at the backend layer (`AsyncBodyProducer`, like
  `BodySink`), since the `Future` type differs per backend (#367).
- **An opt-in misbehaving-server chaos sidecar in the stress harness (`NAVI_CHAOS`)
  (#384).** When set, `run.sh` starts a Python asyncio sidecar per cell that offers
  only the cell's pinned protocol and misbehaves on demand, and the client attacks it
  with a seeded schedule of fault modes alongside the normal verified soak, which keeps
  running as a canary: `stall`, `slowbody`, `truncate`, `garbage`, `vanish`,
  `zerowindow` (h2), `headerbomb`, `redirectloop`, plus port-selected
  `vanish-on-accept` and `stall-on-accept`, each with an h1, h2 and h3 shape. Chaos
  traffic uses separate `Navi` instances with tight timeouts so the canary's pools
  never hold a chaos connection. Four invariants are asserted per cell and routed to
  the FAILURES banner with greppable `CHAOS-FAIL(hang|pin|mode|fd|mem)` prefixes: no
  crash or hang (every interaction is a typed error or a valid `Response` within a
  watchdog), the protocol pin is never violated, no file-descriptor leak and no
  memory leak across the cell. Strict modes assert an exact outcome class; tolerant
  modes accept any typed navi error and tally the class. `NAVI_CHAOS` unset is
  byte-identical to a pre-chaos run. A nightly `stress-chaos` workflow runs the full
  rotation and a self-test that plants an FD leak to prove the assertion has teeth.
- **The `requests` stress workload rotates realistic content types through `/echo`
  (`NAVI_CONTENT_TYPES`, default `octet,text,json,form`) (#381).** The soak only ever
  sent `application/octet-stream` repeat-strings, so navi's typed-body encoders were
  never exercised under load and a byte-echo could not catch a serialization bug. A
  shared deterministic payload catalog now covers binary, text (ASCII, UTF-8, 32 KiB),
  JSON (six documents up to a 294 KB array, sent as a `JsonNode` so the typed encoder
  is on the wire) and form pairs. The server canonicalises JSON and form echoes and the
  client compares parsed trees and decoded pairs, so a byte-echo cannot make it pass.
  Request compression applies to the octet and text kinds only; a `content-encoding` on
  a typed body would misdescribe the plain bytes. Unknown tokens hard-fail at startup.
- **A per-attempt timeout, `config.timeouts.attempt` (#375).** It bounds a single try
  (connect plus that try's reads and its redirect hops) with an effective budget of
  `min(attempt, remaining total)`, and complements the whole-request `total`. Unlike a
  `total` expiry, which is terminal, an `attempt` expiry is retryable under the normal
  policy, so a slow try is abandoned and retried against a fresh connection while
  `total` still caps the request. `0` (the default) disables it. Enforced on every
  client: cooperatively through the connection deadline on sync and batch, by an inner
  guard around each attempt on asyncdispatch and chronos (the outer `total` guard stays
  terminal), and per `fetch` through an `AbortSignal` on `navi/js`.
- **Read-only cookie jar inspection: `client.cookies` (#374).** The jar can now be
  enumerated for debugging on all four clients: `client.cookies` yields a
  `StoredCookie` snapshot (name, value, domain, path, `secure`, `expires`) for every
  cookie across every origin, and the jar gains `items`, `len` and `$`. Enumeration
  reflects stored state as-is and does not prune expired cookies; `expires` reveals
  staleness.

### Changed
- **`sse()` now runs on the caller's client instead of a private one, so an SSE
  stream reaches HTTP/3 with `reconnect = false` and reuses the client's connections
  (#466).** The stream used to be built on `newNavi(client.config)`: a second client
  with its own pool, its own h2/h3 connections, its own TLS session cache and -- the
  part that bit -- its own, empty Alt-Svc cache. navi only reaches h3 through that
  cache, so a `config.http = {H1, H2, H3}` client that had already learned an origin's
  `Alt-Svc: h3` still got an **h2** SSE stream: the private client started cold, and
  with `reconnect = false` there was no reconnect to upgrade on. A caller who needed
  a pinned h3 stream (so it could see connection boundaries, or stop a reconnect loop
  against a stream that is legitimately finished) had to bypass `sse()` entirely and
  hand-roll a `text/event-stream` parser over `api.stream`. The private pool cost the
  rest: every `sse()` paid a fresh connect and TLS handshake, five of them per
  100-event sequence against a server that batches 20 events per connection -- the
  connect churn #145 removed from every other route. The stream now gets a
  config-carrying VIEW of the caller's client (`sharedView`): the SSE-tuned config
  (size cap and read/total timeouts off, and on the sync client the per-read limit set
  from `idleTimeoutMs`) over the caller's own pool, cookie jar, h3 connection tables,
  Alt-Svc cache and TLS session cache plus context store, all by reference, plus a
  second h2 mux table the client keeps for its streams alone (see below). It is deliberately not built through `newNavi`, which replaces the two
  TLS stores on a copied config precisely so a cloned config yields an isolated
  client. So a warm client opens the stream on h3 from its first request with
  `reconnect` off as well as on; an `Alt-Svc` the SSE response itself carries lands in
  the caller's cache (its next request upgrades); and repeated `sse()` calls reuse the
  pooled h1 connection, the h2 mux or the h3 connection with no new handshake.
  `navi/js` already used the caller's client and is unchanged.

  Listed as Changed rather than Fixed because two observable behaviours move with it.
  `SseStream.close()` no longer closes a client: it releases the stream (closing an
  http/1.1 connection that is still mid-body, resetting the stream on a shared h2/h3
  connection) and touches nothing of the caller's, so the client stays usable -- and
  the pool, the shared connections and the TLS caches now live until the **client** is
  closed, which is what already happened for every other request. The flip side is
  that a stream multiplexed onto a shared h2/h3 connection is an in-flight request on
  it like any other, so closing the **client** now ends such a stream (an SSE stream
  on its own http/1.1 connection is checked out and still outlives `close`, per #441):
  close the client when you are done with its streams, as both `close` docs now say.
  And several SSE streams on one client now share one h2/h3 connection rather than one
  each, so they share its concurrent-stream budget too (relevant only well past a
  server's typical `SETTINGS_MAX_CONCURRENT_STREAMS`). On the sync client a stream and
  the client it came from now share mutable state (the connection pool, the cookie jar
  and, on an `-d:naviHttp3` build, the h3 connection table), so the two are **one
  thread-affine unit**: a stream must not be consumed on one thread while its client
  is used on another. Two supporting changes come along: `orphanCloses` on the async
  clients became a ref so the view's displaced-connection teardowns are still reaped by
  the owner's `close()`, and the streaming pooled-reuse path now re-arms a reused
  connection's read timeout from the current config, which #360 had fixed only for the
  buffered path and which matters once a pool is shared between configurations.

  **HTTP/2 is the one thing a stream does not share with the client's requests**: on
  the async clients the client keeps a second mux table for its streams, so an h2
  origin costs one extra handshake for a client's first stream and nothing after it
  (all of a client's streams share that connection with each other, and
  `client.close()` reaps it exactly like a request connection). `timeouts.read` on an
  h2 connection is the transport's socket read timeout, one bound for every stream on
  it, taken from the config that opened it and carried for the connection's whole
  life; its expiry means the peer has gone dark, so the reader exits, `failAll` fails
  every in-flight stream with a replayable class and the connection is retired and
  replaced. That is a *connection* property, and it cannot be two values at once: a
  connection the stream opened (read timeout off) would silently disable the caller's
  `timeouts.read` for every later request on it, and an SSE stream riding a connection
  the caller opened would be killed after one `timeouts.read` of silence -- which is
  exactly what a live, quiet event stream looks like -- taking the caller's other
  in-flight requests with it. Separate connections is the only arrangement where both
  bounds mean what they say, and it keeps `timeouts.read` working as the
  dead-connection detector it has always been. Because that SSE connection then has
  no read bound, the PING keepalive is its only dark-peer detector, so a stream now
  always runs one: `timeouts.h2KeepAlive` comes from the client, except that a client
  which disabled it (`0`) still gets `defaultH2KeepAliveMs` on its SSE connections.
  Without that, a black-holed peer would leave a connection that looks reusable
  forever and every later `sse()` on the client would loop open / idle-timeout /
  reconnect on the same zombie. A live change to `timeouts.h2KeepAlive` reaches an SSE
  connection already up, as it already did a request connection. http/1.1 (pooled, one
  request at a time, read timeout re-armed on checkout) and HTTP/3 (bounded at the
  handshake and then per request, never connection-wide) are shared with the client's
  requests as before, and so is the sync client's h2, whose connections live in that
  same exclusively-checked-out pool -- where, since a half-read response cannot be
  pooled and the sync backend has no background reader to drain one, closing a stream
  mid-stream closes its connection (a stream left to end on its own pools it, and its
  `close()` is then a no-op).

  `maxResponseBytes`, unlike the read bound, *has* become a property of the
  **request**: it moved down into the sans-io HTTP/2 connection, which now caps a
  response body per stream, on the async muxes and the sync client's pooled h2
  connections alike. It is live configuration a caller may change between requests on
  one connection, and the sync client's pooled h2 path previously applied the cap of
  whichever request opened the connection to every later one. `sharedConnCap` still
  binds the owner's cap as a connection default, which is what h3 buffered responses
  -- capped per connection by the driver, since such a response is accumulated in C
  memory and has to be bounded there -- use.

  HTTP/3 **streamed** reads needed the same move, and this is the one behaviour fix
  left in the design: because a view and its owner genuinely share one QUIC
  connection, a streaming submit used to carry the driver's connection-wide
  `cap_body`, so an SSE stream was cut off at the OWNER's `maxResponseBytes` (a
  `ResponseTooLargeError`, or with reconnect on a silent reconnect every N bytes with
  the straddling event lost) where the pre-#466 private client had no cap at all. A
  streaming submit now passes `cap_body = 0`: the body is drained incrementally so
  nothing accumulates in C memory, and the only cap on a streamed h3 read is the
  requesting client's own, applied navi-side per chunk by the same `CappedDecoder` the
  h1 path uses and raising the same `ResponseTooLargeError`. So an `sse()` view reads
  unbounded over the owner's connection while the owner's own `get()` and `stream()`
  on it still stop at the owner's cap; the h3 SSE interop tests now pin all three.
- **The docs now state that `tls.caFile` replaces the system trust store rather than
  adding to it (#437).** Setting `caFile` has curl's `--cacert` semantics on every
  backend, HTTP/3 included: std/net's `newContext` scans the system store only when
  `caFile` is empty (`if caDir != "" or caFile != ""` ... `else` scan, Nim 2.2.10
  net.nim:713-730), and the QUIC leg calls either
  `SSL_CTX_load_verify_locations(caFile)` or `SSL_CTX_set_default_verify_paths()`,
  never both. The README said only that `""` uses the system store while describing
  `caBundle` as added "alongside the system roots (and any `caFile`)", which read as
  all three coexisting, so a corporate root in `caFile` silently broke every public
  https request. The `TlsConfig` table, the TLS section, the in-memory-CA section,
  api.nim's field comments and HARDENING.md's trust-anchor section now name `caFile`
  as the replacing option and `caBundle` as the additive one, with the mechanism
  quoted at the call site in `newTlsContext`. Behaviour is unchanged (#437).
- **The docs now say that a `-d:naviHttp3` build negotiates HTTP/3 by default
  (#448).** `defaultHttpVersions` is `{H1, H2, H3}` in such a build and is the set
  every client starts from, so a client that never assigns `config.http` upgrades to
  h3 as soon as an origin advertises `Alt-Svc: h3`. The README config table, the
  `wantsH3` doc comment, the HARDENING.md HTTP/3 recipe and the THREAT_MODEL.md
  opt-in table all described h3 as something that "must be listed explicitly in
  `http`", which would have led an operator who set the build flag for one service
  to assume the binary's other clients kept h1/h2 semantics (and with them their
  timeouts, TCP egress and, before the h3 TLS-parity work, their TLS posture). The
  opt-in is the build flag, not the field: they now say so, and say that dropping
  `H3` from `http` (e.g. `{H1, H2}`) is how a single client opts out. No behaviour
  changed; `tests/test_strict_http.nim` already pins the build-aware default.
- **The HTTP/3 leg builds its OpenSSL context once per TLS policy instead of once
  per connection (#454).** `navi_h3_new` used to create an `SSL_CTX` and re-load the
  trust store, re-parse `caBundle`, re-decode the PKCS#12 or PEM client credential
  and re-apply the cipher and version bounds on every QUIC connection, so every
  idle-timeout eviction, cold start per origin and server-forced reconnect paid a
  full credential parse (a PKCS#12 decode is deliberately slow). The driver now
  caches the built context and hands out a reference, leaving only `SSL_new` per
  connection, which is what the TCP backends have always done through
  `TlsConfig.contextStore`. The cache is keyed by the owning client plus every input
  that shapes the context (including the size and mtime of the file-based ones, so a
  rewritten certificate is never served from cache), guarded by a mutex, bounded to
  8 entries, and a client's entry is released when the client is closed; a
  connection holds its own reference, so a released or evicted context stays alive
  for as long as the connections built from it. `NAVI_H3_CTX_CACHE=0` restores the
  old per-connection build.
- **The HTTP/3 Alt-Svc mark-broken/mark-working bookkeeping moved into one shared
  `openH3Tracked` template.** The RFC 7838 2.4 sequence added in #432 (catch a
  `QuicError` out of the QUIC open, mark the origin's alternative broken and
  re-raise; mark it working on success) was written out three times, once per h3
  opener: the sync buffered transport in `navi.nim`, the sync streaming leg in
  `private/stream_download.nim`, and the shared async `getH3Conn` behind both the
  asyncdispatch and chronos clients. Each copy repeated the same scheme, host and
  port, so a change to the policy had to be made three times and missing one would
  silently reinstate the per-request handshake stall in that path. All three now
  expand `altSvc.openH3Tracked(host, port, <open expression>)` from
  `navi/core/altsvc`; the open expression is untyped, so one template serves a
  blocking call and an `await`ed one on both async backends, and `QuicError` binds
  at the expansion site (naming it in `altsvc.nim` would be an import cycle).
  Behaviour is unchanged (#453).
- **`TlsConfig.verify` became `TlsConfig.insecureSkipVerify` (#422).** The flag was
  inverted so the zero value is the secure one. Field assignment is unaffected
  (`cfg.tls.verify = false` still compiles, via a `verify`/`verify=` accessor pair),
  but object construction that named the field, `TlsConfig(verify: true, ...)`, no
  longer compiles: pass `insecureSkipVerify: true` to opt out, or drop the field
  entirely to verify. `wantsVerify` is unchanged and still the way to read the flag.
- **`navi/js` marshals body and WebSocket bytes with bulk typed-array copies, and
  its WebSocket queue is a deque.** Every byte of a streamed response body used to
  cross the jsffi boundary through its own dynamic `JsObject` index plus a
  `.to(int)` conversion, and a WebSocket payload through its own `Uint8Array` read
  or write, so a 50 MB download ran 50 million property lookups and int conversions
  and blocked the event loop for the whole of each chunk. Nim's js backend already
  represents a `string` and a `seq[byte]` as a plain JS array of byte values, so
  each conversion is now a single native array copy: `Array.prototype.slice.call`
  from a `Uint8Array` (sink chunks, pull-stream chunks, WebSocket binary receive),
  `new Uint8Array(s)` back out (WebSocket binary send), and one array copy for the
  buffered-body fallback that hands a `.text()` body to a `seq[byte]` sink. It is
  byte-exact for arbitrary binary (no UTF-16 round trip, no `fromCharCode.apply`
  argument-count limit), and a new Node test asserts all 256 byte values survive a
  1 MiB multi-chunk download and a 64 KiB WebSocket echo. `receive` also pops the
  pending-message queue from the head in O(1) instead of `delete(0)`, which was
  O(queue) per message and quadratic under a flooding peer (#412).
- **The streaming WebSocket UTF-8 scanner validates each chunk in place.**
  `scanUtf8` used to build `carry & chunk` and validate that copy, so every streamed
  text frame was copied once more into a chunk-sized temporary just to prepend at
  most three bytes carried over from the last frame. The carried bytes are now
  completed from the head of the new chunk and checked on their own, the rest of the
  chunk is validated in place from that offset (`isValidUtf8` takes an `openArray`),
  and the carry lives in a fixed 4-byte array instead of a string. Scanning a chunk
  now allocates nothing at all (it was two allocations plus a full copy per frame):
  256-byte frames scan ~1.22x faster and 16 KiB frames ~1.02x, allocation-free in
  both cases. Overlongs, surrogates, anything above U+10FFFF, a sequence split at any
  byte boundary and a message that ends part-way through a code point are accepted
  and rejected exactly as before (#414).
- **A received WebSocket message is moved through the assembler instead of being
  copied twice more.** `WsAssembler.offer` took its frame by value, copied the
  payload into its reassembly buffer, and then copied that buffer again into the
  delivered `WsMessage`, so every message cost three copies of its bytes (the
  decoder's included) and briefly held three live copies: a 64 MiB binary message
  moved 192 MiB. `offer` now takes the frame as a `sink` and moves the payload into
  the buffer and the buffer into the message, so an unfragmented message reaches the
  caller with only the decoder's copy and a fragmented one with one copy per
  fragment. The streaming readers no longer pin their opening frame either:
  `readChunk` moves the buffered first frame out rather than returning a copy and
  keeping the original alive for the reader's lifetime (a 64 MiB first frame used to
  stay resident until the reader was collected). Fragmentation, the control-frame
  replies, `maxMessageBytes` and the UTF-8 validation are unchanged, and the close
  echo still carries the whole payload while the message carries only the reason.
  The one visible change for direct users of the sans-io core: `offer` consumes the
  frame it is given, so its `payload` must not be read again afterwards (feed a
  reused `Frame` refilled by `WsDecoder.next`, as the backends do) (#411).
- **HTTP/2 appends header blocks straight from the frame decoder and decodes HPACK
  literals in place.** A HEADERS payload used to be materialized into a `Frame`,
  copied into a local fragment, sliced again to strip the padding and the 5-byte
  priority block, and copied once more into the stream's header buffer -- four
  copies of every header byte (a 100 KiB block moved ~400 KiB) before HPACK even
  ran, with each literal string sliced out a fifth time inside the decoder. HEADERS,
  CONTINUATION and PUSH_PROMISE now go through the same peek path DATA has used
  since #400: padding and priority are skipped by offset arithmetic and the fragment
  is appended to the header buffer with one setLen + copyMem, while `decodeString`
  copies a raw literal once and hands a Huffman-coded one to the decoder as a view
  over the block. Padding and priority validation, the 128 KiB header-block cap (now
  checked before the fragment is copied, not after), CONTINUATION sequencing (RFC
  9113 6.10) and every PROTOCOL_ERROR / FRAME_SIZE_ERROR / COMPRESSION_ERROR
  condition are unchanged (#413).
- **The SSE parser copies each line's value once and moves the event out on
  dispatch.** A line used to be materialized as a string slice, its value sliced out
  of that, and the leading space sliced off again before being appended to the data
  buffer, which `dispatch` then copied into the event: about five copies of every
  payload byte, each one an allocation plus a byte-at-a-time loop. The colon and the
  optional single leading space are now located in the parse buffer and the value is
  copied straight into its field (setLen + copyMem, the shape #400 gave h2), the
  field name is compared in place, `retry:` is accumulated in place with the same
  range check, and the event's buffers are moved rather than copied on dispatch. A
  16 MiB event (the `maxSseEventBytes` ceiling) no longer costs ~80 MB of byte-loop
  copying before delivery: a one-core parse of that event goes from ~41 MB/s to
  ~665 MB/s, and a 100k-small-event stream from ~16 MB/s to ~119 MB/s. Line endings
  (LF, CR, CRLF, and a CRLF split across feeds), the BOM strip, the `data:` join,
  the id-at-dispatch promotion and every size cap are unchanged (#410).
- **The WebSocket frame decoder advances a read cursor instead of front-deleting
  per frame.** `WsDecoder.next` deleted the consumed prefix after every frame, so a
  burst of small messages arriving in one read shifted the whole remainder down once
  per frame (O(N x buffered)); it now advances a cursor and `feed` compacts the
  consumed prefix in place, amortized, the way the h1 parser and the h2 frame decoder
  do. Decoding 1000 40-byte frames out of one 42 KB read goes from ~14.7 ms to
  ~17 us. Framing, fragmentation, control frames and the length caps are unchanged
  (#409).
- **HTTP/2 downloads decode DATA straight into the response body.** The frame
  decoder gained a peek/consume API, so a DATA payload is copied once from the
  decode buffer into the stream body instead of being sliced out into a `Frame`
  first, and the decoder now compacts its buffer in place (moveMem, capacity kept)
  rather than reslicing the leftover partial frame after every read. Nim's string
  slice is an allocation plus a byte-at-a-time loop, which made it ~80% of the
  sans-io h2 receive path; a one-core `feed` + `takeBody` + `ackRecv` microbench
  goes from ~1.6 GB/s to ~17 GB/s. Flow control, size caps and frame validation are
  unchanged (#400).
- **HTTP/2 streamed uploads frame each chunk straight from the producer's buffer.**
  A chunk that fits the send window goes into DATA frames without staging through
  the per-stream send buffer, and the buffer keeps its capacity across chunks instead
  of being reallocated per chunk (#297, #298).
- **HTTP/1.1 streamed uploads coalesce small producer chunks.** Body bytes are
  buffered up to 16 KiB (one TLS record) before each write, and the final chunk plus
  trailers ride the last write, so a chatty producer no longer costs one write and
  one TLS record per chunk. Chunks at or above the threshold are written directly
  (#299).
- **The HTTP/1.1 response parser holds at most one read of body bytes, and shifts
  its parse buffer less.** Chunk data is emitted as it arrives instead of being
  buffered whole, so a server that declares one multi-megabyte chunk no longer parks
  that chunk in the parser and the response size cap can fire mid-chunk; the
  consumed prefix is reclaimed in place (and only once the shift pays for itself)
  rather than by rebuilding the buffer on every read; and body bytes are appended
  straight out of the parse buffer with no slice temporary. A chunk whose data is not
  followed by CRLF is still rejected before the response can complete, so the
  connection is never pooled (#244).
- **A small buffered upload leaves with the request head in one write.** A body up
  to 16 KiB (one TLS record) is packed with the head, so the common small request
  costs one write and one TLS record instead of two; a larger body is still written
  separately and never copied to prepend the head. Streamed chunk sizes are written
  into the output buffer directly, without a formatted temporary per chunk (#244).
- **BREAKING: the request `body` is now type-dispatched, and the `json`,
  `multipart`, and `bodyStream` parameters are removed (no deprecation).** The
  `body` argument of `request`/`post`/`put`/`patch` dispatches on its type: a
  `string` is the raw body (default `""`), a `JsonNode` is sent as JSON
  (`application/json`), a `Multipart` as `multipart/form-data`, a `BodyProducer`
  or a closure `BodyIterator` streams a chunked upload, and any other value is
  serialized to JSON via `std/jsonutils` (`application/json`). The `BodyIterator`
  arm ends the body at `finished(it)` rather than a `""` yield, skipping an empty
  mid-stream chunk so it cannot truncate the upload. Migrate `json = X` /
  `multipart = @[...]` / `bodyStream = P` to `body = X`. `buildRequest` now takes
  a `ResolvedBody` (produced by `toBody`) instead of the removed parameters.
  `post`/`put`/`patch` gain streaming (they forward the typed `body`). The `form`
  parameter is unchanged and stays outranked by a typed `body` (precedence:
  typed body > form > raw string). `body = nil` is now a compile error. On the js
  backend a streamed body is still buffered (`fetch` cannot stream a request
  body); the iterator wrapper only returns `""` at the true end of body, so
  buffering cannot truncate it (#365).

### Fixed
- **A failed stress cell now says which origin died and shows what the servers
  logged.** `nimble stress*` runs the container with `--rm` and `run.sh` keeps the
  server logs in a temp dir, so a dead origin left nothing behind but the client's
  `ECONNREFUSED`. `run.sh` now watches every origin process during a cell (a `/proc`
  read per origin every 5s) and prints one `origin DIED` line, with the cell time,
  the moment one exits. When a cell fails it also prints each dead origin's exit
  status (a hypercorn worker killed by signal N shows as status 256-N, so 247 is a
  SIGKILL, usually the OOM killer) and the last 40 lines of every `srv-*.log` and
  `caddy.log`, so `docker logs` carries the server side. A passing cell prints nothing
  extra.
- **The stress harness's hypercorn origins no longer leak every connection a client
  closes while idle, which OOM-killed one in the js `mixed` soak.** Two 8-hour `mixed`
  js soaks failed at about 5h15m and 5h50m, the second on `ECONNREFUSED
  127.0.0.1:9447`. The Docker VM's kernel log showed why: the global OOM killer had
  SIGKILLed a hypercorn worker at 0.8 to 0.95 GB in each run, and hypercorn's master
  shuts its port once its worker exits non-zero. hypercorn 0.18 does not stop a
  connection's idle timer when the client closes it between requests, so the
  connection, its TLS transport and asyncio's 256 KiB buffer live on until
  `keep_alive_timeout`, which the harness sets past the whole soak: about 370 KB per
  closed connection, for the rest of the run. navi's native clients keep pooled
  connections open and never hit it; undici closes an idle socket after about 4s, so
  the js cell leaked steadily (the native h1 cells' workers stay at about 75 MB after
  6h). `tests/stress/server/hypercorn_eof.py`, applied when `app.py` loads, stops the
  idle timer at EOF and never re-arms it, so a closed connection is released as soon
  as its in-flight streams finish.
- **navi/js replays a request whose connection died before any response, as the
  native backends do, and its transport errors now say why they failed.** An 8-hour
  `mixed` js soak failed at about 5h15m on a single `json-array POST -> IOError:
  navi: fetch failed: fetch failed`. undici rejects `fetch` with a bare
  `TypeError("fetch failed")` and keeps the reason in `err.cause`, and navi dropped
  it, so the failure could not be told apart from a keep-alive race (a second soak
  with the cause kept traced it to the dead origin above). The native engine
  raises `KeepAliveRaceError` for that case and replays it on a fresh connection when
  that is safe (an idempotent method, or an `Idempotency-Key`; RFC 9110 9.2.2). navi/js
  had no such path: it retried only the verbs in `retry.methods`, so a keyed POST was
  never replayed. Now a `fetch` rejection whose cause is socket-level (`ECONNRESET`,
  `EPIPE`, `ECONNABORTED`, `UND_ERR_SOCKET`, `UND_ERR_CLOSED`) raises
  `KeepAliveRaceError`. The js retry loop gives it one immediate replay per attempt
  when `replayableAfterError` holds, then applies `shouldRetryAfterError`, the native
  policy, so a keyed POST also retries under `retry.limit`. Connect-phase failures
  (refused, DNS, TLS) stay a plain `IOError` and are not replayed for POST. Every
  `fetch` and body-read error message now ends with the cause, for example
  `navi: fetch failed: fetch failed (UND_ERR_SOCKET: other side closed)`. A body read
  that fails after the headers (undici's `TypeError("terminated")`) also used to escape
  every `except CatchableError` as a foreign JS error, including the SSE reconnect
  loop's and `drain`'s. It is now an `IOError`, so SSE reconnects through it and
  callers can catch it. `nimble jsReplay` covers all of this under Node. The js
  `mixed` stress cell now sends an `Idempotency-Key` on bodied requests, as the native
  cell already did.
- **A fast HTTP/2 download no longer holds the event loop, so a streamed upload next to
  it runs at 6.5x its old rate and the requests, WebSocket and SSE traffic beside it
  4x to 15x (#461).** The mixed soak's h2 cells moved an upload at about 6 MB/s
  next to a 450 MB/s download, on both async clients (h1 and h3 were fine). The cause
  was scheduling, not flow control: an `await` on a future that is already finished
  does not return to the event loop on chronos or asyncdispatch, so a mux loop whose
  reads kept completing at once never yielded. The connection reader on a TLS socket
  that always had bytes buffered went on reading, and the body puller (`each`,
  `drain`, a sink) whose stream queue had filled then drained all of it, up to the
  whole 8 MiB receive window, in a single pass. Meanwhile every other connection
  waited, including the one carrying the upload, which can only send one peer window
  (64 KiB under hypercorn) per WINDOW_UPDATE its reader gets to read, so what bounds
  it is the number of loop turns per byte downloaded. The transport's fairness slice
  (#462, below) yields at most every 2000 us, about 500 turns a second however fast
  the download runs, which alone caps such an upload near 500 x 64 KiB = 32 MB/s. So
  the mux reader and the body puller (`readChunk`, shared by `each`, `drain`, the
  sink path and the WebSocket tunnel, which pops bytes the reader already queued and
  never enters the transport at all) each give the loop a turn every 64 KiB (one read
  buffer) they move without parking, and the turn rate follows the download. A loop
  that parks for real resets its count, so a transfer the network paces pays
  nothing. The streamed request body needs no budget: its sends go through the
  slice and it parks on the peer's window. The yield is a
  zero-delay timer on both runtimes: asyncdispatch runs callbacks queued during its
  callback drain in that same drain (so `callSoon` would never let the selector in),
  and chronos leaves tick callbacks out of its poll timeout (so `stepsAsync` can park
  in the selector on an idle loop).
  Measured on the mixed h2 cell (20 s, 64 MiB transfers, hypercorn, main vs this
  branch back to back on one machine, with the #462 slice in both layers' final
  form): chronos upload 128 MB to 832 MB, requests 3778 to 22809, ws round-trips
  1704 to 16625, sse events 0.66M to 2.55M; asyncdispatch upload 128 MB to 832 MB,
  requests 4900 to 24794, ws 1901 to 29489, sse 0.42M to 2.64M. The download slice
  gives up the share it was taking from the others (10624 MB to 4288 MB on chronos,
  10112 MB to 3648 MB on asyncdispatch); a solo h2 `streamDownload` cell is
  unchanged within noise (chronos 514 vs 502 MB/s over three runs each,
  asyncdispatch 513 vs 537 MB/s) and so is solo `streamUpload`. What remains of the
  gap is the server's receive window: hypercorn's 64 KiB caps an upload at one window
  per round trip, which navi cannot widen. `test_h2_fairness` (both async backends)
  queues a whole 8 MB download and then drains it next to an upload on the same mux:
  the drain must let the loop turn and the upload get past its first window, where
  before it took zero turns and the upload sat at 64 KiB until the drain finished.
  The body puller also no longer ends a stream short: a read carrying a stream's
  last DATA and END_STREAM marked it ended before the reader moved that body into
  the stream's queue (the reader awaits its acks in between), so a pull that ran in
  that gap, or a reader that died there, dropped the tail. On Windows chronos, where
  the ack's write parks, a WebSocket-over-h2 tunnel lost its last frames this way.
- **A saturated TLS transfer no longer holds the async event loop across a run of
  synchronous reads or writes (#462).** Both async runtimes resume an `await` on
  an already-finished
  future in place, and both TLS read/write paths can complete without parking while
  the socket keeps up: the asyncdispatch backend calls `SSL_read`/`SSL_write`
  straight on the fd and only waits on WANT_READ/WANT_WRITE, and on chronos 4.4 (what
  `chronos >= 4.0.0` resolves to today) the stream transport's `fastRead` reads
  straight off a readable socket and `fastWrite` writes straight into a writable one,
  so the TLS pump's reads and writes finish in place too (chronos 4.0 and 4.2 have
  only `fastWrite`, so there only the write side ran this way). So an h1 download (or
  SSE feed) arriving faster than it was consumed, or an upload whose send buffer kept
  draining, ran read after read with the loop never getting a turn. On Windows the
  asyncdispatch backend did it over plain TCP too: a WSASend that completes at once
  still resolved asyncdispatch's string `send` future from a callback, which looked
  like a real park (restarting the slice) while the callback queue, drained in a loop
  that services no timers, ran the upload back to back; `sendAll` now uses the
  pointer overload, whose future completes in place. In the mixed h1
  stress cell that held the client loop for 160-250 ms per turn (a 10 ms timer fired
  ~175 ms late), and the buffered `/echo` requests sharing it fell to ~50 ops/s
  against ~2300 solo, against hypercorn and the native vortex origin alike, which is
  what ruled out the server. `recvSome` and `sendAll` on both backends now yield to
  the loop once the thread's connection I/O has run `naviFairSliceUs` (default 2000,
  an `intdefine`) without a real suspension, and any real suspension restarts the
  slice. The yield is a due zero-length timer rather than `stepsAsync`, whose tick
  chronos leaves out of the poll timeout (alone on the loop it would block in the
  selector forever). The bound is per I/O call, not absolute: the slice is checked
  when a read starts or a write ends (a write is issued first, so concurrent writes on
  one connection still start in call order), so one large buffered write (an in-memory body is
  encrypted in a single call) still runs to completion, and HTTP/3 does not pass
  through these entry points at all. On the h2 mux the yield runs in the mux's own
  send, before the stream is recorded as on the wire, and a stream abandoned before
  its first frame reached the transport (a chronos cancellation on the mux's send
  chain or on the yield) is now dropped without a RST_STREAM: the peer never saw it,
  and a RST_STREAM on an idle stream is a connection error (RFC 9113 6.4) that took
  every other stream on the connection down with it. A sender cancelled while queued
  on that chain also no longer releases the senders behind it before the send it was
  waiting on has written, which could put a higher stream id on the wire first. An
  upload chunk cancelled at the same points had already debited the connection's
  send window when it was framed; that credit is now given back, where before every
  such cancel shrank the window for good (`refundUnsent`). Mixed
  h1, 20 s, 64 MiB transfers, back to back on one machine: chronos `req` 40-51 to
  260-326 ops/s and asyncdispatch 50 to 562-676 ops/s, with ws round-trips and SSE
  events up 6-19x, loop lag 160-250 ms to 4-7 ms, and both stream slices still
  moving 450-500 MB/s between them (the download's share drops, since it no longer
  monopolises the loop). The mixed h2 cell gains too (chronos `req` 194 to 260
  ops/s, lag 13.6 to 7.5 ms), and the solo `requests` cells are unchanged within
  noise. The h2 mux reader rides the same `recvSome`, so it is bounded the same way.
  `fairYield()` exposes the check for code that loops on work that can complete
  without parking. The mixed stress cells' final line now reports the client
  loop lag (`lag avg Xms max Yms`) so a starved slice can be told from a slow
  origin. The js mixed cell's ~70 ops/s is a different case: each js request worker
  manages ~7 ops/s both solo (~170 ops/s over 24 workers) and mixed (~70 over 10),
  so that cell is bound by the js client's own per-request latency, not by navi or
  the other slices, and the stress README now says to read it against the js solo
  cell.
- **A WebSocket over HTTP/2 is no longer reset once it has carried
  `maxResponseBytes` (#470).** `websocket(..., http = {H2})` opened its dedicated
  h2 connection with the client's `config.maxResponseBytes` as the connection's body
  cap (the asyncdispatch and chronos clients via `newH2Mux`, the sync client via
  `initH2Conn(sharedConnCap)`), and the Extended CONNECT tunnel stream registers no
  cap of its own, so it inherited that one: every inbound DATA frame counted toward
  the stream's body total, and once the frames received over the socket's whole life
  passed the cap the h2 layer sent RST_STREAM. The async clients then raised
  `ResponseTooLargeError` from `receive()`, and the sync one saw the tunnel close.
  With the 32 MiB or 5 MiB cap `HARDENING.md` recommends, a long-lived socket died
  after that much traffic, while the same client over h1 or h3 ran indefinitely
  (the h3 leg already opens its QUIC connection with no body cap). The h2 tunnel
  connection is now opened with cap 0 on all three native clients, which is safe
  because nothing but the tunnel ever rides it. The asyncdispatch and chronos tunnel
  mux also no longer content-decodes: it used to run tunnel bytes through the
  response decoder whenever the CONNECT 2xx named a `content-encoding` (a CONNECT
  2xx has no content, RFC 9110 9.3.6), which with cap 0 would have been an unbounded
  decompression bomb; tunnel bytes now pass through verbatim, as they already did on
  the sync, h1 and h3 legs. So `maxMessageBytes` on
  `websocket()` is the only size bound on a WebSocket over every protocol, as the
  docs already said; plain h2 responses on the same client still honour
  `maxResponseBytes`. `HARDENING.md` and the README now say outright that
  `maxResponseBytes` is a response-body cap and does not bound a WebSocket. Tests:
  the h2 ws legs need TLS + ALPN, so the regression guard for the call sites is the
  `ws_h2` Docker interop, which fails on the unfixed code. The unit tests cover the
  layers below: the h2 mux cap spec (both async backends) drives `newH2TunnelMux`,
  the constructor `doWebsocketH2` now uses, carrying 4x a 1 KiB cap and passing a
  gzip-labelled tunnel through undecoded, with a capped mux (reset) and a
  decompressing one (decoded) as controls; `test_h2_connect` checks the sans-io
  `H2Conn` the sync driver builds (cap 0 unbounded, cap 1024 reset). The `ws_h2`
  interop runs all three clients with
  `maxResponseBytes = 1024`, tunnelling over 20 KB (312 KB on sync), checking that
  `maxMessageBytes` still rejects an oversize message and that a 4 KiB h2 response
  on the same client still raises `ResponseTooLargeError`.
- **`src/navi/backend/h3client.h` ships with the package, so `-d:naviHttp3` builds
  against an INSTALLED navi compile again (#465).** `installExt = @["nim", "cpp"]`
  copied the HTTP/3 driver's `h3client.cpp` into an installed package but not the
  `h3client.h` it includes, so `nimble install navi` followed by
  `nim c --mm:orc --threads:on -d:ssl -d:naviHttp3 app.nim` ended in
  `h3client.cpp:30:10: fatal error: h3client.h: No such file or directory`, on every
  client and every memory manager, while the same program built with
  `--path:<checkout>/src` was fine. Nothing here could see it: every build in this
  repo and every CI job compiles `--path:src`, where the whole checkout is present,
  so the header was reachable everywhere except the one place a user gets navi from.
  The list is now `@["nim", "cpp", "h"]` -- an extension rather than an
  `installFiles` path, so a renamed or relocated backend cannot reintroduce the gap.
  Downstreams that worked around it by pointing `--path` at a checkout (nim-vortex's
  stress client image, cryo2010/nim-vortex#397) can go back to the installed package
  once a tag carries this. The blind spot itself is closed by a new `packaging` CI
  job plus a step in the HTTP/3 job: `tests/packaging/installed_build.sh` installs
  the working tree into a throwaway nimble dir, asserts that every non-.nim build
  input under `src/` arrived (what `{.compile.}` names, what those sources
  `#include` transitively, and every file carrying a build-input extension), and
  then compiles and runs a consumer of all three native entries against that
  install, `-d:ssl` on a plain runner and `-d:naviHttp3` inside the h3 toolchain
  image, where the installed `h3client.cpp` is actually handed to the C++ compiler.
- **On asyncdispatch, `timeouts.total` no longer means "memory retained for this
  long": a finished request is released at once instead of staying reachable from its
  own timeout timer (#468).** `guard` bounded a request with
  `await fut or cancelFut or sleepAsync(ms)` and std/asyncdispatch cannot take a timer
  back off the dispatcher's heap, so when the request won the race the spent timer
  stayed in that heap for the rest of `timeouts.total`, still holding the `or`
  combinator's future and closures -- live memory, reachable rather than cyclic
  garbage, so no `GC_fullCollect` could reclaim it. The resident heap therefore grew
  with request rate x `timeouts.total` x per-request state: in a container soak at
  12k req/s with a 60 s total the heap climbed to 610 MB (RSS 818 MB) and only fell
  once the timers began expiring, and because the streaming path guards EVERY
  `readChunk` by what is left of the deadline, a long-`total` download retained a set
  per 64 KiB chunk read and grew without bound until the client was OOM-killed. The
  guard, the `connect` bound, both per-read bounds and the h2 GOAWAY grace now share
  one `withinMs` helper that keeps the timer in a local, races it explicitly, clears
  the timer's callbacks the moment the request wins, and empties its own closure env
  so neither loser can keep the other (or the exchange) alive; it also appends its
  callback instead of replacing the awaited future's callback list, so it can never
  drop a callback the caller installed. Holding the race was `or`'s half of the
  problem alone, and `guard`'s core was navi's one `or` race on the hot path: the
  four `withTimeout` bounds converted alongside it already unlinked the loser, since
  Nim 2.2.10's `withTimeout` clears whichever side lost, and what they gain here is
  the second half. Because the heap entry itself cannot be removed -- a few hundred
  bytes in a release build, about a kilobyte in a debug one, where `newFuture`
  captures a stack trace -- a bound longer than one second is now armed in one-second
  slices that re-arm against a monotonic deadline (so expiry lands at the same instant
  as before, and any timeout at or under a second is armed exactly once, as before). A
  spent slice is reclaimed within a second of the request finishing instead of in
  `totalMs`, which is what makes retention independent of the configured timeout:
  measured per request with a 10-minute total, 2243 bytes stayed live indefinitely
  before, where the settled figure afterwards is within ~50 bytes of the same client
  with no total timeout at all. That settled figure is the IDLE one, and the slicing
  is a cap rather than a cure: under sustained load up to one second's worth of
  completed requests is still waiting on its spent slice, roughly 1.2 KB each in a
  debug build, so the soak above would hold ~14 MB at 12k req/s instead of 610 MB --
  bounded by the rate alone, not by the rate times `timeouts.total`. chronos was never
  affected (its guard cancels the timer in its `finally`), and the two bounds that are
  armed once per connection rather than per request or per read, the SSE connect and
  the WebSocket keepalive's re-raced parked read, keep `withTimeout` on purpose, with
  the reason recorded at each.
- **An encrypted PKCS#8 DER private key is decrypted with `tls.password`, and PEM is
  detected by its `-----BEGIN` boundary rather than by the first byte (#436).** A DER
  key file went to `SSL_CTX_use_PrivateKey_file(..., SSL_FILETYPE_ASN1)`, which calls
  `d2i_PrivateKey` and never consults the passphrase callback, so an
  `EncryptedPrivateKeyInfo` key (`openssl pkcs8 -topk8 -outform DER -v2 aes-256-cbc`)
  failed with a generic "could not load the DER private key" while the configured
  passphrase was silently ignored, contradicting the documented `password` and
  auto-detected DER encoding. Navi now decodes DER keys itself: `d2i_PrivateKey_bio`
  for a traditional or unencrypted PKCS#8 key, then `d2i_PKCS8PrivateKey_bio` with
  navi's own passphrase callback (never OpenSSL's, which would prompt on the
  terminal), and the failure names the encrypted-PKCS#8 case and whether a password
  was set. The HTTP/3 leg had the same defect in its `SSL_FILETYPE_ASN1` fallback and
  now shares the two-step loader, its two messages, and the passphrase
  callback's "no usable password" return, so a key that will not load reports
  the same reason whichever leg was asked for it. The PEM/DER sniff no longer tests the first byte for
  the ASN.1 SEQUENCE tag either: a file is PEM when a `-----BEGIN` boundary starts one
  of its lines, so a PEM key beginning with the character `0`, or carrying the
  explanatory text RFC 7468 5.2 allows, is no longer misrouted to the DER loader
  (#436).
- **The chronos TLS pump no longer stops reading while one of its own writes is in
  flight, and it no longer starts a second, forbidden read from the write path
  (#444).** `readSome` (and the handshake loop) called `flushOut` on every
  `SSL_ERROR_WANT_READ`, and `flushOut` took the pump's write lock *before* looking
  at whether the write-BIO had anything to send. `write` holds that same lock across
  `drainOut`'s `await transport.write`, so the connection's only reader was parked
  for the full duration of any outbound write with nothing of its own to flush: on an
  HTTP/2 connection one large buffered upload delayed every inbound frame for every
  other stream (HEADERS, DATA, WINDOW_UPDATE, RST_STREAM, GOAWAY) and starved the
  keepalive's frame tick, and against a peer that stops reading while its own send is
  blocked neither side could proceed, since our write needed the peer to drain and
  the peer needed us to read. The read path now checks `bioCtrlPending` first and
  drains only when no writer owns or is queued for the lock; a writer's `drainOut`
  loop re-checks the write-BIO after every transport write, so the rare output the
  read path itself queues (a TLS 1.3 KeyUpdate answer, a `no_renegotiation` alert)
  still leaves in order under the lock. Separately, the write path's
  `SSL_ERROR_WANT_READ` branch used to issue its own `transport.readOnce` while the
  mux reader was parked in one; chronos permits a single pending read per transport
  and raised "Read operation already pending!" immediately, which the pump swallowed
  as an EOF and turned into a torn-down connection with every in-flight stream
  failed. Only a TLS 1.2 peer-initiated renegotiation could reach it, so
  `SSL_OP_NO_RENEGOTIATION` is now set on every navi TLS context built against
  OpenSSL 1.1.0 or newer (RFC 9113 9.2.1 forbids renegotiation for HTTP/2 regardless,
  TLS 1.3 has none, and navi never asks for one): OpenSSL answers a `HelloRequest`
  with a warning alert instead, and a peer that still drives `SSL_write` to want
  input gets a clear protocol error rather than a phantom EOF. That option is set in
  `newTlsContext`, so on OpenSSL 1.1.0 and newer it reaches the **sync and
  asyncdispatch** clients too, where it is a deliberate behaviour change rather than
  a fix: a TLS 1.2 server-initiated renegotiation used to complete transparently
  under their blocking `SSL_read` (`SSL_MODE_AUTO_RETRY`) and `driveHandshake`, and
  some Apache and IIS deployments use exactly that to defer a client-certificate
  request until a protected resource is asked for, so those connections now take a
  `no_renegotiation` alert and typically fail; such a server has to request the
  certificate in the initial handshake instead (see HARDENING.md). It is not set on
  OpenSSL 1.0.x or on LibreSSL, which spend that option bit on an unrelated flag
  (`SSL_OP_NETSCAPE_DEMO_CIPHER_CHANGE_BUG` and `SSL_OP_NO_DTLSv1` respectively) and
  number their own `SSL_OP_NO_RENEGOTIATION` differently or not at all; the clear
  protocol error covers the chronos pump there. The dual-buffer `wrInBuf`/`FeedSide`
  machinery that described the concurrent-read model chronos forbids is gone.
- **A URL with no host is rejected instead of turning into a TLS connection with
  no identity check (#435).** `verifyPeer` skipped the whole identity step when
  `host` was empty: no SNI was sent, `SSL_set1_host` was never called and the
  post-handshake `X509_check_host` / `X509_check_ip_asc` was not run, so any
  certificate chaining to a trusted CA was accepted for whatever answered on the
  socket. Nothing upstream rejected such a URL: `std/uri` parses `https:///path`
  to hostname `""`, and the empty host then reached the handshake over a configured
  `unixSocket` (whose connect never resolves a host) or, on a platform whose
  `getaddrinfo("")` resolves to loopback, over TCP to 127.0.0.1:443. Empty-host URLs
  that name a scheme navi dials (`http`, `https`, `ws`, `wss`) are now refused with
  a `ValueError` in `buildRequest`, on every redirect hop (`redirectRequest`) and in
  the WebSocket openers, which covers the sync, asyncdispatch, chronos, js, streaming
  and HTTP/3 legs. A redirect can reach the shape too: RFC 3986 resolution keeps an
  absolute `Location` verbatim when its scheme differs from the base's, so
  `http:///y` off `https://a.test/x` resolves to the scheme `http` with an empty
  host (under the same scheme the Location is relative and inherits the base host).
  The TLS layer fails closed as a backstop: with verification on, an empty host
  raises before the handshake starts (`bindExpectedIdentity`) as well as after it
  (`verifyPeer`), and `navi_h3_new` refuses it on the QUIC leg for the same reason,
  where `SSL_set1_host(ssl, "")` would have cleared the expected-name list and
  still reported success.
  `insecureSkipVerify` remains an explicit opt-out, so the Unix-socket and raw-fd
  paths that deliberately connect without an identity are unaffected, as is a
  `unixSocket` proxy carrying a URL that does name a host. A schemeless relative
  target still resolves as before. The WebSocket openers now also match the
  `ws://` / `wss://` prefix case-insensitively (RFC 3986 3.1: the scheme is
  case-insensitive), which fixes a longstanding silent TLS downgrade: a target
  like `WSS://host/chat` kept its scheme, so `isTls` (a comparison against
  `https`) read false and the default port became 80, and a caller that asked for
  a secure WebSocket got a cleartext handshake. The sync and async openers now
  share one `parseWsUrl` helper, so the scheme mapping and the host check exist in
  one place.
- **An `Alt-Svc` header is only learned from a response that arrived over TLS
  (#434).** All four record sites (the sync buffered transport, the shared async
  `recordAltSvc` used by the buffered and streaming legs, and the sync streaming
  download) stored the advertisement under the hardcoded `https` origin key without
  checking the scheme of the request that produced it, so an `Alt-Svc: h3="..."`
  header received over cleartext `http://host:port` was cached as the h3 endpoint for
  `https://host:port` and consumed by later https requests (whose lookups have always
  been `isTls`-gated). An on-path attacker on the plain-http leg of a host that is
  also reached over https could therefore pick the QUIC endpoint for the https origin,
  or evict the origin's real advertisement with `clear`, for up to the advertised
  max-age. RFC 7838 2.1 requires the alternative to be authenticated for the origin
  and discourages honoring the header from an insecure origin. The gate now lives in
  one place, `AltSvcCache.recordFrom`, which takes the request URL and drops the
  header unless `url.isTls`; every transport goes through it, so a record site can
  no longer skip a policy that none of the four applied before.
- **A sync establishment or read budget is one wall clock, and running out of it
  raises navi's `TimeoutError` (#442).** Two residues of the per-syscall budget.
  `tcpConnect` (the proxy leg) gave every address in the resolver's list a fresh full
  `connectMs`, so a proxy hostname with N blackholed addresses cost N budgets; it now
  opens one deadline and hands each attempt what is left of it, stopping once that is
  nothing. And a bounded handshake whose readiness wait simply expired reached the
  caller as `ValueError("TLS handshake timed out for ...")`, which `Timeouts.connect`
  ("TCP connect + TLS handshake") says must be a `TimeoutError` and which made
  `connectAcross` treat the expiry as a broken address and re-race the rest of the
  pool; the wait now raises the connect timeout itself, and `connectAcross` lets a
  `TimeoutError` through instead of trying another address inside a spent budget.
  Separately, `sslReadSome` computed its read budget once, spent most of it in the
  readiness wait and then armed `SO_RCVTIMEO` with that same pre-wait figure, so a
  TLS 1.3 session ticket or a partial record arriving late in the window bought the
  `recv` inside `SSL_read` a second full window: one read could stall for ~2x
  `timeouts.read` and overshoot `timeouts.total` (only rechecked between reads) by as
  much. The budget is now a deadline that the wait and the read both spend from, and
  the socket timeout is armed with the remainder (floored at 1 ms, since 0 means
  "block forever"); `recvWithin` does the same with the caller's own bound. On
  Windows a lapsed `SO_RCVTIMEO` under `SSL_read` reports `WSAETIMEDOUT` rather than
  `WSAEWOULDBLOCK`, which the read loop had been classifying as an unclean EOF
  instead of a read timeout; it now uses the platform-correct test, read before any
  other syscall can overwrite the thread's last error.
- **A timed-out asyncdispatch connect no longer keeps racing the remaining addresses
  and handshaking in the background (#443).** asyncdispatch has no cancellation, so
  the `establish` future a `connectMs` deadline gives up on keeps running. It used to
  catch the very error the timeout path's own socket shutdown caused, treat it as an
  address that failed, and carry on around its `while pool.len > 0` loop: another
  Happy-Eyeballs TCP race and another full handshake (SSL_CTX, mTLS, SPKI pin) against
  the origin, once per remaining address, after the caller had already received
  `TimeoutError` and moved on. Worse, when the deadline landed while `happyConnect`
  was still racing there was no fd yet, so the shutdown had nothing to wake and the
  freshly won socket went through the whole handshake unowned; a follow-up handshake
  that then stalled against the same slow peer was never woken and pinned its fd and
  SSL session until the peer gave up. Under a retry loop against a multi-address host
  this multiplied connection attempts against the origin by the address count. The
  timeout path now flips a shared `abandoned` cell before shutting the socket down,
  and `establish` checks it at every point where it would otherwise start new work:
  the top of each pool iteration, immediately after `happyConnect` returns (closing
  the socket it just won), after a SOCKS5/CONNECT tunnel completes, and after the Unix
  connect. An abandoned connect therefore makes exactly the one attempt that was in
  flight, and the `closeSync` backstop still reclaims a conn that was fully built
  right at the deadline, exactly once. The chronos backend was already safe: its
  `withTimeout` cancels `establish` structurally and its `except CancelledError`
  branch deliberately declines to re-race, which the new interop test now pins down as
  the control leg.
- **An HTTP/3 session is only created once the peer has selected the `h3` ALPN
  protocol (#445).** `h3client.cpp` offered ALPN `h3` but never read
  `SSL_get0_alpn_selected`, and `navi_h3_bind` verified only the certificate before
  creating the nghttp3 session. Nothing else on that path enforces a selection:
  ngtcp2's `crypto_ossl` binding does not look, and OpenSSL's
  `no_application_protocol` check lives in `ossl_quic_tls_tick`, which only its own
  native QUIC stack runs -- not the third-party TLS interface ngtcp2 uses. So a
  non-compliant QUIC listener that completed the handshake without selecting any
  protocol was treated as an h3 peer: navi opened the control/QPACK streams,
  submitted the request, and the failure surfaced late as a stream reset
  (`QuicSubmittedError`), which the fallback rules refuse to replay for a
  non-idempotent method -- an error the application could do nothing with.
  `navi_h3_bind` now requires exactly `h3` before the session exists, so the failure
  is a clean pre-submit `QuicError` any method may fall back from, and the
  `CONNECTION_CLOSE` navi writes on the way out carries
  `crypto_error(no_application_protocol)` (transport error `0x178`) so the peer
  learns why. A server that selects a *different* protocol was already rejected by
  OpenSSL itself (#445).
- **The one-time init of ngtcp2's OpenSSL crypto binding is now thread safe
  (#447).** `navi_h3_new` guarded `ngtcp2_crypto_ossl_init` with a plain
  `static bool crypto_inited` set after the call: check-then-set, with no mutex,
  atomic or `call_once`. In a `--threads:on` program (Nim 2.2's default) two threads
  each owning a client and opening their first HTTP/3 connection could both observe
  the flag false and both run the init, which unconditionally re-fetches and
  overwrites its file-scope `EVP_CIPHER`/`EVP_MD` globals without freeing the old
  ones: a one-time leak of the first call's EVP objects, plus a data race on the flag
  and on ngtcp2's globals that TSan reports. The guard is now the initialiser of a
  function-local `static const int`, whose initialisation C++ makes thread safe by
  construction, and a non-zero result fails `navi_h3_new` with a recorded reason
  instead of being retried silently per connection (#447).
- **HTTP/3 TLS failures now explain themselves instead of printing to stderr
  (#446).** Every TLS and transport failure in the h3 driver (`h3client.cpp`) was
  reported with `fprintf(stderr, ...)` plus a null/-1 return: an unparseable
  `caFile`, a client credential that would not load, a missing peer certificate, an
  X509 verify error whose only trace was a bare number. Library code wrote
  unconditionally to the host process's stderr, while the Nim wrappers turned the
  same failures into a fixed-text `QuicError` that named no cause at all -- so an
  application could not tell a certificate rejection (a UDP-only MITM while TCP is
  clean) from a black-holed path, and the attempt, the stderr line and the fallback
  repeated on every request. The driver now records a reason and a `NaviH3ErrCode` in a
  thread-local slot (`navi_h3_last_error`, declared in `h3client.h`) for every
  failure its connect, bind, pump, flush and TLS-configuration paths report,
  including the `X509_verify_cert_error_string` text for a verification failure, and
  writes to stderr nowhere; the result of `SSL_CTX_set_default_verify_paths` is
  checked too, rather than silently leaving an empty trust store behind. Those entry
  points also clear the slot on the way in, so a reason always belongs to the call
  that just failed, and a reason a callback recorded while a packet was being handled
  (an nghttp3 stream error, a peer flooding before the session is bound) is kept
  rather than overwritten by the generic `read_pkt` failure that carried it out.
  The three wrappers (`quic.nim`, `quic_async.nim`, `quic_chronos.nim`) put that
  reason into the error they raise, and certificate/identity and TLS-policy failures
  now raise the new **`QuicTlsError`** -- a `QuicError` subtype, so the engine's
  fallback classification and `openH3Tracked`'s mark-broken bookkeeping are
  unchanged, but a caller can finally distinguish a TLS rejection from a network
  failure. The type lives in `navi/backend/quic` (and is re-exported by
  `quic_async`/`quic_chronos`); the `navi`, `navi/asyncdispatch` and `navi/chronos`
  entry modules re-export no QUIC error type, as before, so an application that
  catches it by name imports `navi/backend/quic` too (#446).
- **In-memory TLS key material can be zeroed out of a live client, and every transient
  buffer navi allocates for it is cleansed (#438).** `tls.password`, `tls.keyPem` and
  `tls.certPem` are ordinary Nim strings that `newNavi` copies into `client.config`
  and keeps for the client's lifetime, because the SSL_CTXs are built lazily -- one
  per ALPN shape on first connect -- so navi could not drop them after the first one;
  nothing zeroed them once OpenSSL held the decrypted key, and the loaders freed the
  key-file contents and the PKCS#12 bytes uncleansed. A core file, heap dump or
  memory-disclosure bug in a long-running process therefore read the passphrase and
  the PEM private key in cleartext at several addresses. The loaders now zero every
  buffer they allocate for key material, on the failure paths too, and no longer
  materialise a temporary copy of `keyPem`. The new `clearTlsSecrets` builds the
  remaining contexts eagerly and then zeroes navi's copy of the three fields, so a
  client (mTLS included) keeps working afterwards; `cfg.tls.clearTlsSecrets()` and
  the exported `cleanse` do the same for a config or a secret string the caller still
  holds, which navi cannot reach because `newNavi` takes the config by value. The
  client-level wipe is refused while HTTP/3 is enabled on a `-d:naviHttp3` build, as
  the h3 driver rebuilds its context from those fields per connection and keys its
  context cache on their values. `cleanse` writes through a volatile pointer, so an
  optimising build cannot drop the stores as dead; what it cannot do is reach a
  secret that came from a literal, a `const` or `staticRead`, since that payload is
  read-only and shared, so read key material at run time. Building a TLS context no
  longer leaks the `SSL_CTX` (a few hundred KB with the trust store) when the
  credential, CA bundle, version bounds or cipher list turn out to be unusable, which
  the eager context build made easy to hit: the context is destroyed on the way out.
  Documented in README and HARDENING.
- **A TLS session from a peer that failed the hostname, pin or verify-callback check
  is evicted instead of being re-offered to the origin (#440).** For TLS 1.2 and
  below OpenSSL's new-session callback fires inside the handshake, before navi's
  post-handshake checks (`verifyPeer`'s hostname/IP match, the SPKI pins and
  `verifyCallback`, all run by `postHandshakeVerify`) can reject the peer, so the
  session of a refused peer -- an interception proxy with a chain-valid but unpinned
  certificate, say -- was stored under `host:port` and presented on the next connect
  to that origin, keeping that peer's session and certificate in memory until
  something replaced the entry. There was never a verification bypass (on resumption
  OpenSSL restores `verify_result` and the peer certificate, so the same check fails
  again). A rejection now removes and frees the origin's entry and marks the
  connection's slot, so a TLS 1.3 NewSessionTicket arriving after the rejection is
  declined too; `applySession` clears the mark when a new SSL is bound, so the sync
  backend re-racing the remaining addresses still caches the one that works. Wired
  through all three native backends. On the wire the stale offer was visible only on
  chronos, which closes cleanly since #431: the sync and asyncdispatch reject paths
  free the SSL without a shutdown, and OpenSSL then marks that session not_resumable
  by accident.
- **A TLS ticket arriving after `client.close()` no longer leaks its `SSL_SESSION`
  into the emptied session cache (#441).** `close` freed and cleared the cache table
  but left the cache object live, and a connection that was checked out rather than
  pooled -- a live WebSocket or SSE stream, an in-flight h1 request -- keeps its
  `SessionSlot` and stays up across the close, so a server sending a TLS 1.3
  NewSessionTicket afterwards had that session inserted into the emptied table and
  owned by navi, freed only by a second `close` that typically never comes. `close`
  now marks the cache closed before freeing it, and the new-session callback declines
  ownership (returns 0) for a closed cache so OpenSSL frees the ticket itself; the
  flag is never cleared, so no later insert can reopen the cache. The whole insert
  policy moved out of the C callback into `offerSession`, ordinary Nim that is
  unit-tested. Consequence worth knowing: a request made on a client after `close`
  does a full handshake instead of resuming, which the `close` docs now say.
- **The TLS session cache allocates its `ex_data` index in the SSL class on LibreSSL
  and OpenSSL 1.0.x too (#439).** `ensureExIdx` passed a hard-coded `0` as the
  `CRYPTO_get_ex_new_index` class, which is `CRYPTO_EX_INDEX_SSL` only from OpenSSL
  1.1.0 on; LibreSSL (every version) and OpenSSL 1.0.x number `CRYPTO_EX_INDEX_BIO`
  0 and the SSL class 1, so on those libraries navi drew its index from the BIO
  counter and then stored it on `SSL` objects. Measured on the macOS system LibreSSL
  (`OPENSSL_VERSION_NUMBER` 0x20000000): `SSL_get_ex_new_index` hands out SSL-class
  0 then 1, while `CRYPTO_get_ex_new_index(0, ...)` returns 0 from the BIO counter,
  so navi's index collided with SSL-class index 0. It worked standalone but left the
  index unregistered in the SSL class, so a co-resident library that legitimately
  allocated the same SSL-class number with `dup`/`free` callbacks would have had them
  invoked on navi's `SessionSlot` pointer at `SSL_free`/`SSL_dup`, and
  `onNewSession` could have cast a foreign pointer to a `SessionSlot`. navi now
  allocates through the library's own `SSL_get_ex_new_index` (a real export exactly
  where the numbering differs, a macro from 1.1.0 on) and, when that symbol does not
  resolve, picks the class from `getOpenSSLVersion()`. Session resumption is on by
  default, so this ran on every TLS connection; the OpenSSL 3 CI target was
  unaffected.
- **An IP-literal origin over HTTP/3 is matched against the certificate's
  `iPAddress` SAN and is no longer offered as SNI (#451).** `navi_h3_new` handed
  every origin -- DNS name or numeric address alike -- to `SSL_set1_host`, the
  DNS-name entry point, and then sent it verbatim as `server_name`. Sending an IP
  literal as SNI is what RFC 6066 3 forbids, and origins that select a certificate
  or a virtual host from SNI answer such a handshake with the wrong certificate or
  reject it outright. The identity binding was equally accidental: `SSL_set1_host`
  matches an address only through an internal `X509_VERIFY_PARAM_set1_ip_asc`
  fallback that a bracketed literal (`[::1]`, the form a URL authority uses for
  IPv6) slips past, leaving the address to be matched as a DNS name, which no
  certificate answers. The QUIC leg now makes the same split the TCP backends make
  in `openssl_ctx.bindExpectedIdentity`: an origin that parses as an IPv4 or IPv6
  literal -- brackets stripped -- is bound with `X509_VERIFY_PARAM_set1_ip_asc` and
  carries no `server_name`, while every other host keeps `SSL_set_hostflags` +
  `SSL_set1_host` and its SNI. A mismatched address is still rejected before any h3
  stream is opened. Covered by a new `tests/interop/http3` probe on all three
  openers (sync, asyncdispatch, chronos) against a Caddy origin whose certificate
  carries `IP:127.0.0.1` and which echoes back the `server_name` it received.
- **The sync backend's proxy handshakes are bounded by the connect budget again
  (#452).** `timeouts.connect` is a wall-clock bound on establishment, and the
  asyncdispatch and chronos backends enforce it that way: one `withTimeout` around
  the whole `establish` (TCP connect, the proxy handshake, the TLS handshake). The
  sync backend had no such wrapper. It armed `SO_RCVTIMEO` with the full budget and
  relied on that, but a socket receive timeout bounds each `recv`, not the exchange:
  every byte that arrives restarts it. A proxy trickling one byte just inside each
  window therefore kept the CONNECT reply loop (which since #428 reads to the
  `CRLFCRLF` terminator) alive for up to 16384 reads, i.e. 16384 x the budget of
  wall clock, before the 16 KiB head cap raised; the SOCKS5 handshake and the
  blocking TLS handshake had the same shape, and each phase was additionally armed
  with a *fresh* full budget. `connect` now opens one budget at the top and every
  step spends what is left of it: the tunnel drivers re-arm the socket timeouts per
  read through a handle that carries the deadline, a spent budget raises navi's
  connect `TimeoutError` (not a spurious "proxy closed the connection"), and a
  bounded TLS handshake is driven non-blocking against that same deadline instead
  of a per-`recv` timeout. `connectAcross` likewise bounds its whole re-race loop
  once rather than per address. The socket is handed to the request phase with no
  leftover receive timeout, as before: reads poll and re-arm their own budget.
- **A `-d:naviHttp3` build compiles again with `--threads:off` (#450).** The sync
  WebSocket-over-h3 pump declared its `Channel` and `Thread` state at module scope,
  so `nim check -d:naviHttp3 --threads:off` failed with `undeclared identifier:
  'Channel'` before reaching any of navi's code, even though the sync `websocket`
  entry already refused the h3 transport on a threadless build with a clear error.
  The pump types and procs now live behind `when compileOption("threads")`, matching
  that gate, and the `wkH3` transport arm carries no state when it cannot be built.
  Nim 2 defaults to `--threads:on`, so only a project that opts out was affected;
  everything else in a threadless h3 build (all h3 requests and streaming, h1/h2
  WebSockets, and h3 WebSockets on the async clients, which use no pump thread) was
  already fine and stays so. The CI compile matrix now runs `nim check` over the
  three native entries with `-d:naviHttp3` in both thread modes, so the gap cannot
  reopen.
- **A TLS connection that ends without `close_notify` can no longer truncate a
  read-until-close body (#426).** All three native TLS read paths reported a
  transport close that arrives without a TLS `close_notify` -- an injected RST, a
  bare FIN, a crashed origin -- as the same clean EOF that `SSL_ERROR_ZERO_RETURN`
  produces. For a response with no `Content-Length` and no chunked framing (an
  HTTP/1.0 origin, a `Connection: close` error page, an un-chunked event stream)
  the close is the only body delimiter, so the h1 parser marked the body complete
  and navi returned a silently truncated 200. Length- and chunk-delimited bodies
  were never exposed: the parser already rejects those when they end early.
  The clean-vs-unclean distinction is now kept instead of discarded. Each native
  connection records whether its TLS stream ended with a `close_notify` (the sync
  and asyncdispatch backends in the `SSL_ERROR_SYSCALL` and catch-all branches of
  their `SSL_read` loops, the chronos pump when the transport EOFs or fails before
  OpenSSL reports `ZERO_RETURN`) and exposes it as a `closedCleanly` transport op,
  which is always true for a plaintext connection. The h1 body drain and the
  streamed-body/SSE chunk reader consult it and raise `IOError` ("TLS connection
  closed without close_notify; response may be truncated") when a read-until-close
  body ends on an unauthenticated close. Reads still return an EOF rather than
  raising at the primitive, so an EOF before any response bytes stays a keep-alive
  race the engine replays on a fresh connection, and servers that close idle
  keep-alive connections with a bare FIN keep working. Such a connection is never
  pooled (an until-close body is not reusable in the first place). A new interop
  test, `nimble tlsTruncate`, drives a Python TLS server that cuts the stream with
  and without `unwrap()` and asserts the rejection and the control case on all
  three native clients.
- **TLS session resumption now works on the chronos backend (#431).** `ChronosTls`
  freed its `SSL` without ever calling `SSL_shutdown`, and OpenSSL treats that as a
  bad session: `SSL_free` runs `ssl_clear_bad_session`, which marks the `SSL_SESSION`
  not_resumable. That object is the very one navi cached for the origin (the
  new-session callback stores the pointer OpenSSL handed it), so re-presenting it on
  the next connection bought nothing and every chronos connection did a full
  handshake -- a certificate chain and an extra round trip each time -- while the
  sync and asyncdispatch clients with the same config resumed. Peers also never
  received a `close_notify`. Both `close` and `closeSync` now clear the error queue
  and call `SSL_shutdown` before `SSL_free`, and `close` drains the write-BIO onto
  the transport first (bounded, best effort) so the alert actually reaches the peer.
  `resumeSessions` is on by default, so this is a latency win on the chronos client
  with no configuration change. A new interop check asserts the second connection to
  an origin reports a reused session, on all three native backends.
- **Cancellation is no longer swallowed by the chronos TLS pump (#430).** `feedIn`,
  the read that moves ciphertext off the transport into OpenSSL's read-BIO, caught
  `CatchableError` -- which in chronos includes `CancelledError` -- and reported it as
  a clean EOF. A structured cancel that landed while the pump was parked in `readOnce`
  therefore never reached the caller: with `timeouts.read` set, a stalled TLS response
  came back as an empty read instead of a `TimeoutError`, the engine saw an EOF before
  any response and raised `KeepAliveRaceError`, and the retry layer **replayed the
  request on a fresh connection** (any idempotent method, or any method carrying an
  `Idempotency-Key`) while the cancel that was meant to stop it sat in `cancelAndWait`;
  with a `timeouts.total` deadline or a `CancelToken`, the right error was still raised
  but only after that replay had run its course. The same blanket handler in the
  connect loop turned a cancelled handshake into "this address failed", so a cancelled
  connect went on to re-race the remaining addresses with no bound left. `feedIn` now
  re-raises `CancelledError` so it propagates out through `handshake`/`readSome`, the
  connect loop tears the attempt down and re-raises rather than moving to the next
  address, and `ChronosTls.close` shields its transport teardown with `noCancel`
  instead of catching the cancel (re-raising there would have leaked the SSL and its
  BIOs). The plaintext read path, which only ever caught `AsyncStreamError`, was
  already correct.
- **The chronos backend no longer discards establishment errors when a connect timeout
  is set, and never hands back an unverified Unix-socket TLS session (#420).** With
  `timeouts.connect` configured, `connect` called `withTimeout(establish(), ...)` and
  never read the establish future back. chronos completes `withTimeout` with `true`
  whenever the inner future has *finished*, a failure included, so every establishment
  error -- DNS, connection refused, handshake failure, chain or hostname verification,
  an SPKI pin mismatch, a rejecting verify callback -- was dropped and a half-built
  connection was returned. On the TCP path the caller then saw a generic "send on a
  closed connection" instead of the real reason, which the engine reclassifies as a
  keep-alive race and may replay; on the Unix-socket path, whose TLS branch had no
  failure teardown at all, `conn.tls` was still pointing at a live, fully handshaken
  SSL, so the request went out over a connection whose identity check had FAILED.
  `connect` now keeps the establish future and awaits it after the timeout check (the
  shape the asyncdispatch backend already used), and the Unix-socket branch runs the
  same teardown as the TCP one (close the SSL and the transport, clear `conn.tls`),
  which also stops it leaking an fd, an SSL and its BIOs on every failed handshake.
- **A PKCS#12 client credential now presents the intermediates the bundle carries
  (#425).** `usePkcs12` passed a nil CA out-param to `PKCS12_parse` and installed
  only the leaf and the key, so a client certificate issued by an intermediate CA
  and exported as `.p12` (the usual corporate shape: root -> issuing CA -> client,
  `openssl pkcs12 -export -certfile`) went on the wire bare. Servers that trust only
  the root -- `openssl s_server -CAfile root.pem`, nginx `ssl_client_certificate
  root.pem` -- could not build the path and rejected the handshake with "unable to
  get local issuer certificate", while the identical credential converted to PEM
  worked, because `useCertChainPem` does install the chain. Since `pkcs12File` has
  the highest precedence in `loadClientCert`, no other `TlsConfig` field could
  supply the missing intermediates. navi now asks `PKCS12_parse` for the CA stack
  and installs it with `SSL_CTX_set0_chain`, freeing it if the install fails.
- **An encrypted client key with no configured passphrase now fails instead of
  prompting on the terminal (#424).** `useKeyPem` passed a nil password callback to
  `PEM_read_bio_PrivateKey` whenever `tls.password` was empty, so OpenSSL fell back
  to `PEM_def_callback`, which prints `Enter PEM pass phrase:` on `/dev/tty` (or
  stdin) and reads synchronously. A service whose secret injection yielded an empty
  password therefore blocked inside `newTlsContext` -- and under asyncdispatch or
  chronos that is the whole event loop -- for as long as stdin stayed open, rather
  than raising the intended "could not read the private key (wrong password?)". navi
  now always installs its own `{.cdecl.}` callback, which hands OpenSSL the
  configured password or returns 0 (`PEM_R_BAD_PASSWORD_READ`) when there is none.
  A `keyFile` or `keyPem` configured without any certificate no longer reaches
  std/net's `newContext`, whose `SSL_CTX_use_PrivateKey_file` prompts the same way;
  it is now rejected up front as the misconfiguration it is (`keyPem` alone was
  previously ignored in silence).
- **The expected hostname is now bound into the TLS handshake, and a subject CN no
  longer rescues a certificate whose SANs all mismatch (#423).** On the sync,
  asyncdispatch and chronos backends nothing was written into the SSL's
  `X509_VERIFY_PARAM` before connecting: the chain was checked during the handshake
  but the identity only afterwards, by `verifyPeer`. A peer presenting a chain-valid
  certificate for some other name therefore passed OpenSSL's in-handshake
  verification, and an mTLS client sent it the client `Certificate` and
  `CertificateVerify` before the mismatch was noticed, disclosing its identity to a
  party hostname verification would have rejected. `newClientSsl` / `newClientSslMem`
  now call `SSL_set1_host` (DNS names) or `X509_VERIFY_PARAM_set1_ip_asc` (IP
  literals) before the handshake, so a mismatch aborts it before the client's second
  flight; `verifyPeer` stays as the redundant post-handshake check. The host-match
  flags also changed: `X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT` (inherited from std/net)
  is gone and `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS` is set, matching the HTTP/3
  transport, so a certificate carrying dNSName SANs is judged on those SANs alone
  (RFC 9525) and partial wildcards such as `fo*.example.com` are rejected. A
  SAN-less certificate still matches on its CN, so private CAs that issue CN-only
  certificates keep working. Libraries too old to export the binding entry points
  (some LibreSSL builds) keep the previous post-handshake-only behaviour rather than
  failing to start.
- **The QUIC handshake is bounded by `connectMs`, and an h3 endpoint that will not
  connect is no longer retried on every request.** ngtcp2's `settings.handshake_timeout`
  was left at its `UINT64_MAX` default and neither the sync `drive_until` loop nor the
  asyncdispatch/chronos handshake loops carried a deadline, so the h3 leg was bounded
  only by the 30 s QUIC idle timer no matter what `connectMs` said. On the very common
  network that drops outbound UDP/443 to an origin advertising `Alt-Svc: h3`, that cost
  a ~30 s stall before the TCP fallback, and the Alt-Svc cache was only ever mutated on
  success, so the *next* request paid it again, and the one after that, until the
  advertisement's `ma` expired. `connectMs` (then `totalMs`, else a 30 s default) is now
  plumbed into the QUIC handshake as `settings.handshake_timeout` and bounds all three
  backends' handshake loops, and a handshake that fails before anything is submitted
  marks that origin's h3 alternative broken (RFC 7838 2.4) for a backoff window that
  doubles from 60 s up to 16 minutes, so later requests go straight to h2/h1. A
  successful h3 connection clears the backoff, and a re-advertisement of the same
  alt-authority deliberately does not (an origin repeats its `Alt-Svc` header on every
  TCP response, which would otherwise put the client straight back on the dead path);
  a *different* alt-authority starts clean. `openWsH3`'s docstring now matches what it
  does, since its `connectMs` bound previously started only after the QUIC handshake
  had already completed (#432).
- **HTTP/3 now honors the whole `TlsConfig`, not just `caFile` and `verify`.** The
  QUIC leg built its own `SSL_CTX` in `h3client.cpp` from those two fields alone, so
  `pinnedKeys`, `verifyCallback`, `caBundle`, the client credential
  (`pkcs12File`/`certPem`/`certFile`) and `ciphers`/`cipherSuites` were all silently
  dropped on h3 and `postHandshakeVerify` never ran there. In a `-d:naviHttp3` build
  H3 is in the default `http` set and the client upgrades to it after any `Alt-Svc`
  header, so the documented "replace verification entirely" mode (`verify = false`
  plus `pinnedKeys` or a `verifyCallback`) produced an *unauthenticated* QUIC
  connection to anything answering on UDP 443, and with `verify = true` a pin was
  bypassed on h3 exactly where a mis-issued certificate would have been caught. A
  `caBundle`-only private CA and mTLS instead failed the h3 handshake and fell back
  to h2/h1 with no signal, and an mTLS client was anonymous over QUIC. The FFI now
  carries navi's full TLS policy across as one struct (`NaviH3Tls`, in the new
  `backend/h3client.h`): the QUIC context adds the `caBundle` roots to its store,
  installs the client credential (PKCS#12 including its chain, or a PEM/DER chain and
  key, with an explicit password callback that fails rather than prompting on a tty),
  and applies the cipher selection. The peer's leaf is exported through two new FFI
  calls, so the SPKI pin comparison and the `verifyCallback` run from Nim right after
  the handshake and before the connection is bound into the pool or carries a
  request, on all three openers (`h3Open`, `openConnAsync`, `openConnChronos`) and
  `openWsH3`; a rejection raises the same `ValueError` with the same wording as the
  TCP backends, so the error surface does not depend on which leg was taken. QUIC is
  TLS 1.3 only (RFC 9001), so a `maxVersion` below TLS 1.3 now makes navi skip the
  advertised h3 endpoint and stay on h2/h1 rather than fail the request. With
  `verify` off and no pins or callback configured, behavior is unchanged (#419).
- **The sync backend's readiness waits use `poll(2)` (`WSAPoll` on Windows) instead of
  `select(2)`, so a connection on a descriptor above `FD_SETSIZE` no longer aborts the
  process or reports a bogus timeout (#429).** `waitReadable`, `waitWritable` and the
  Happy-Eyeballs race went through `std/nativesockets`' `selectRead`/`selectWrite`,
  which `FD_SET` the raw descriptor into a fixed 1024-bit `fd_set` with no range check.
  Inside a process already holding ~1024 descriptors (a server or worker with a raised
  `RLIMIT_NOFILE` that also makes outbound requests), navi's socket lands above that
  ceiling and the `FD_SET` either aborts the process on a fortified glibc build
  (`bit out of range 0 - FD_SETSIZE on fd_set`), corrupts the stack, or makes `select`
  fail with `EINVAL`. Since every call site only tested `> 0`, the `-1` was
  indistinguishable from an expiry, so a ready connection raised `TimeoutError`
  ("read timed out", or a connect timeout) on every request. It affected TLS and plain
  http alike, but only when a read, total or connect timeout was armed: with no
  timeout the wait is skipped entirely. The waits now poll a stack `pollfd` (the
  Happy-Eyeballs race reuses one buffer across rounds, so a wait still allocates
  nothing), `POLLHUP`/`POLLERR` count as ready so the following `recv`/`SO_ERROR`
  surfaces the real error exactly as before, `EINTR` retries with the time that is
  left, and a genuine poll failure now raises `IOError` with the errno text rather
  than passing for a timeout. Timeout semantics are unchanged. Windows was never
  affected (its `fd_set` is a counted array) and keeps an `SO_ERROR` fallback on the
  connect wait, because `WSAPoll` before Windows 10 2004 does not signal a failed
  connect.
- **A failed TLS handshake over a Unix socket no longer leaks a descriptor, an SSL
  and an SSL_CTX on the asyncdispatch client (#427).** The `pkUnix` branch of the
  backend's `connect` had no exception handler, so when `newClientSsl`,
  `driveHandshake`, `verifyPeer` or `postHandshakeVerify` raised (bad chain, hostname
  mismatch, SPKI pin failure, handshake error) the just-connected socket stayed
  registered on the dispatcher, the SSL was never freed, and with a bare `TlsConfig`
  (no client context store) the unshared SSL_CTX was never destroyed. Nothing
  downstream could reclaim them: the exception propagates out of `establish` before
  the connection is returned, a value-type `Conn` has no destructor, and the
  `connectMs` backstop only covers an establish that TIMED OUT, not one that failed.
  Every retry leaked another set. Both branches of `establish` now share one
  `tearDownAttempt` helper that frees the SSL, destroys an owned context and closes
  the socket, so the Unix path reclaims exactly what the TCP path always did (and,
  as a side effect, so does the `https` over a Unix socket without `-d:ssl` error).
  Measured over the new interop leg: 40 failing handshakes used to leak 40
  descriptors and now leave the count unchanged.
- **A send racing a connection close on the asyncdispatch client no longer writes
  through a freed TLS session (#421).** `sslRead` has long refused to read once the
  shared teardown flag reaches `csClosed`, because `freeConn` calls `SSL_free` before
  `closeSocket` and a parked read is woken by that `closeSocket`, i.e. after the free.
  The write side had no such guard. A `sslWrite` parked on `WANT_WRITE` (a body upload
  against a stalled peer, or the h2 mux's serialised writes when the reader hits a peer
  reset in the same tick) is not woken by the shutdown on Linux, where a reset reports
  readability and error but never `EPOLLOUT`: it stays parked right through
  `close`, and its continuation then called `SSL_write` on the dangling pointer. The
  same `csClosed` check now sits at the top of `sslWrite`'s loop, so it is re-run after
  every `WANT_READ`/`WANT_WRITE` retry as well as on entry, and the plaintext `sendAll`
  path consults the flag too (it only tested `fd == invalidFd`, which `freeConn` never
  sets on the Conn value copies the stream layers hold, so it could write to a
  descriptor number the process had already reused). Two neighbouring paths that could
  also run after `freeConn` were closed the same way: `shutdownConn` is now a no-op on
  a closed connection rather than shutting down a recycled descriptor, and an expired
  `recvWithin` no longer parks its abandoned read on a connection that was closed under
  it (which left the read unowned and its failure unobserved). Both parked writes and
  post-close sends now fail with a plain `IOError`, which the stream layers already
  treat as a connection drop.
- **A `TlsConfig` built with the object constructor no longer silently skips peer
  verification (#422).** `TlsConfig.verify` was a plain `bool`, so its zero value was
  `false` and the documented `TlsConfig(caFile: "corp-ca.pem")` hardening idiom (which
  the api.nim doc comment and the three wss examples recommended) produced a config
  with verification off: `newTlsContext` built a `CVerifyNone` context, `verifyPeer`
  returned before any chain, hostname or IP-SAN check, std/net never even loaded the
  supplied CA bundle, session resumption was off, and the same `wantsVerify = false`
  was forwarded to the HTTP/3 client. Any certificate from any peer was accepted with
  no error, while the field's own doc comment claimed the default was on. The field is
  now `insecureSkipVerify`, whose zero value (`false`) verifies, so a bare
  `TlsConfig()`, `TlsConfig(caFile: ...)`, `defaultTls()` and `initNaviConfig()` all
  authenticate the peer. `wantsVerify` is its inverse, the examples and the
  README/HARDENING/THREAT_MODEL prose were corrected, and `tls.verify` survives as a
  getter/setter pair so existing `cfg.tls.verify = false` opt-outs keep compiling.
- **The HTTP `CONNECT` proxy reply is now read to its blank line instead of with a
  single `recv`.** `proxyConnectDriver` took one read of at most 1024 bytes and only
  prefix-matched `HTTP/1.1 200` / `HTTP/1.0 200`. TCP does not guarantee the status
  line and the headers arrive together, so a proxy that flushes the status line first,
  or replies with more than 1024 bytes of `Via`/`X-Cache`/`Proxy-Agent` headers, left
  header bytes on the socket; OpenSSL then read them as the ServerHello and the
  request failed with a TLS handshake error rather than a tunnel error. The driver now
  loops on the backend read primitive until it sees `\r\n\r\n`, capped at 16 KiB
  (a longer head, or EOF before the terminator, raises a clear proxy error), parses the
  three-digit status code and accepts any 2xx per RFC 9110 9.3.6 instead of matching two
  literals, and puts the status line in the error text so a 407 or 403 is diagnosable.
  Bytes arriving after the blank line are now rejected with an explicit error rather
  than silently dropped: no backend can push them back into its TLS read path, and a
  conforming proxy never sends them because the TLS client speaks first. Covered by a
  new `tests/interop/http_connect.sh` (`nimble httpConnect`) that drives all three
  native clients through a split reply, an oversized reply and a 407 (#428).
- **`navi/js` request bodies now go on the wire as the Nim string's bytes, like every
  native backend.** `buildInit` handed the body to `fetch` as a `cstring`, and on the
  js backend that conversion decodes the string's bytes as UTF-8 into a JS (UTF-16)
  string, which `fetch` then re-encodes as UTF-8. The round trip is only the identity
  for a body that is already valid UTF-8: any other byte >= 0x80 was replaced with
  U+FFFD (`EF BF BD`), so binary uploads (gzip, images, `application/octet-stream`)
  arrived corrupted and longer than they were sent (a 256-byte body of every byte
  value arrived as 384 bytes, first mismatch at byte 128), and a latin1 text body was
  silently transcoded while its `Content-Type` charset still claimed the original
  encoding. The body is now passed as a `Uint8Array` of those bytes, so `fetch`
  transmits them verbatim. One knock-on: `fetch` no longer adds its default
  `Content-Type: text/plain;charset=UTF-8` to a raw string body that carries no
  Content-Type, which matches the native clients (a body whose type is implied, such
  as JSON or a form, still sets its own header). The streamed download side has been
  byte-exact since #412; this was the last lossy byte path in `navi/js`. Covered end
  to end under Node by `tests/interop/js_bytes.sh` (#417).
- **The sync WebSocket-over-h2 tunnel no longer buffers a peer flood without bound
  (#407).** Its Extended CONNECT stream now opens in sink mode and `receive` acks the
  bytes the application consumed, matching the async tunnel: while a large `send` waits
  for the peer's WINDOW_UPDATE, inbound DATA is bounded by the advertised receive
  window instead of being replenished eagerly frame by frame.
- **HTTP/1 header, chunk-size and WebSocket-handshake lines are now capped at
  `maxHeaderListBytes` (128 KiB) and scanned incrementally.** A peer that opened a
  status line, header field, chunk-size or trailer line and then streamed non-CRLF
  bytes forever grew the parse buffer without bound (`maxResponseBytes` caps only
  body bytes), and every 64 KiB read re-scanned the whole unterminated line, so CPU
  was quadratic in header size; the sync and async WebSocket `101` readers had the
  same unbounded accumulation. Both now stop at the shared cap h2 already applied to
  a CONTINUATION flood and raise the new `HeaderTooLargeError`, and the CRLF search
  resumes from the previously scanned offset instead of restarting at the read
  cursor. (#406)
- **A multiplexed HTTP/2 read no longer sizes every stream's body to the whole
  decoder buffer.** `handleData` sized each stream's per-batch body to
  `frames.remaining`, everything still buffered for the connection including other
  streams' frames, so on a mux every stream that got any DATA in a read allocated a
  read-sized string that then travelled through `takeBody` into the sink queue: one
  64 KiB read carrying a ~100-byte frame for each of 200 SSE subscriptions produced
  ~12.8 MB of live capacity for 20 KB of body, bounded in bytes by the connection
  window but not in capacity. The hint is now the run of contiguous DATA frames for
  that stream at the head of the buffer, so a stream is sized for what it actually
  receives; a single-stream download is still one run, keeping the #401 fast path
  (one sizing per read, no regrowth). (#408)
- **A decoded body is no longer cut short when the codec's output fills the 16 KiB
  decode scratch exactly.** The inflate loop stopped as soon as zlib had consumed
  every input byte, even when the scratch came back completely full; zlib pulls input
  into its own bit buffer, so that happens with a match still half written, and the
  pending bytes (plus the `Z_STREAM_END` behind them) were dropped. A headerless
  `deflate` body a few dozen bytes past a scratch boundary decoded to exactly 16384
  bytes and was then reported as truncated by the buffered path and delivered short by
  the streamed one. Both loops now drain the codec while it keeps filling the buffer,
  and the zstd loop does the same for a frame it has only partly flushed (#405).
- **An HTTP/3 connection now says goodbye: `close` sends a CONNECTION_CLOSE before
  freeing the connection.** The h3 driver used to drop its UDP socket and free the
  ngtcp2/nghttp3/OpenSSL state without telling the peer anything, so a server had no
  way to learn the connection was over and held its per-connection state until its own
  idle timer fired (~30 s for quic-go, which is what Caddy runs). Under connection
  churn that pins thousands of dead connections server side -- the sync h3 stress cell
  drove the Caddy front to 3.45 GB RSS against ~70 MB for the same load over the async
  clients. Teardown now writes a CONNECTION_CLOSE (H3_NO_ERROR once the handshake has
  completed, transport NO_ERROR before that) and sends that one datagram first, so the
  peer releases its state immediately; the write is best effort, and a connection
  already closing or draining is left alone. The client also advertises a 30 s
  `max_idle_timeout` now, which bounds peer retention even when the close datagram
  never arrives (a crash, a killed process, a lost packet); the existing 15 s
  keep-alive PING sits comfortably below it, so a pooled idle connection is unaffected.
- **The sync client pools HTTP/3 connections per origin instead of opening and
  closing one per request.** Only the async backends kept live h3 connections; the
  sync `h3Transport` did a full QUIC handshake for every request and tore it down in a
  `finally`, so a client talking h3 to one origin paid a handshake per request and
  left the server a dead connection behind each time. It now keeps one connection per
  origin (the QUIC twin of the h1/h2 pool), reusing it for the next request on a fresh
  stream, and drains the whole table in `close` and in the destructor leak-guard. A
  connection is dropped and closed on any transport failure, and, because the sync
  backend runs no background pump (nothing emits keep-alive PINGs between requests), a
  connection idle for more than 20 s is retired pre-emptively rather than probed -- a
  cold connect is provably pre-submit, so every method stays safe to send. If a pooled
  connection turns out to be dead anyway, the request is retried once on a fresh
  connection under the same replay rules the h1/h2 pool applies to a stale keep-alive
  socket. The sync streaming download/upload paths still use a connection per stream
  (one blocking drive loop owns the connection while the body is pulled).
- **The chronos client shuts a socket down before closing it, so the last write is
  delivered.** chronos's `closeWait` calls `closesocket` straight away, with no
  `shutdown` first; on Windows that could drop the bytes written just before the
  close, so a WebSocket close frame (or a TLS close_notify) sent right before
  `close` reached the peer as a bare EOF. `close` now sends FIN first (bounded to a
  second, best effort), matching what the asyncdispatch client already did.
- **A buffered compressed body that ends mid-member now raises instead of being
  returned part-decoded.** Buffered decoding no longer has its own copy of each
  codec: it feeds the body to the same decoder a streamed response uses, so the
  multi-member/multi-frame rules, the raw-deflate fallback and the size cap have one
  home and a buffered fetch cannot disagree with a streamed one about the same bytes.
  The visible change is truncation: a `br` or `zstd` body cut short used to come back
  silently partial, and now raises `IOError` with the same
  "compressed response body truncated" message the streamed path uses (a truncated
  gzip body already raised, as a generic malformed-body error) (#244).
- **A streamed `zstd` body made of several concatenated frames is decoded whole.**
  RFC 8878 allows a zstd body to be a run of frames back to back, the way RFC 1952
  allows a gzip body to be several members. The buffered path already decoded them
  all, but the incremental decoder marked itself done at the first frame end, so a
  streamed (or h2-muxed) multi-frame body was silently truncated to its first frame.
  A completed frame is now treated as a clean boundary and decoding continues while
  input remains, exactly as the gzip member path does. Trailing bytes after the last
  member/frame are still rejected rather than ignored (#244).
- **WebSocket over HTTP/3 now gates its Extended CONNECT on the server's
  `SETTINGS_ENABLE_CONNECT_PROTOCOL`.** The h3 path opened the CONNECT stream as soon
  as the QUIC handshake finished, without waiting for the peer's SETTINGS or checking
  that it allowed the extended CONNECT protocol, contrary to RFC 9220 / RFC 8441 3
  (navi advertised the setting to the server, which says nothing about the server).
  An origin that does not support WebSocket over h3 therefore failed late and
  obscurely, via a stream reset or an h3 error, where the h2 path fails immediately
  with a clear diagnostic. All three h3 clients (sync, asyncdispatch, chronos) now
  drive the connection until the peer's SETTINGS frame lands, bounded by the same
  connect/handshake deadline, and then raise the h2 path's `ProtocolError` -- "navi:
  server does not support WebSocket over HTTP/3 (no SETTINGS_ENABLE_CONNECT_PROTOCOL);
  use an h1 WebSocket" -- before anything is submitted (#393).
- **The h3 driver no longer drops stream data that arrives before its nghttp3 session
  is bound.** The session is created once the QUIC handshake completes, but the
  server's control stream (carrying its SETTINGS) can ride in the very datagram that
  completes the handshake, and ngtcp2 never re-delivers what the receive callback
  consumed, so those bytes were lost. They are now parked (bounded) and replayed into
  nghttp3 at bind time, with their flow-control offsets extended then. Found while
  adding the Extended CONNECT gate above, which otherwise waited forever for a
  SETTINGS frame that had already been thrown away (#393).
- **A misbehaving SSE server can no longer spin the reconnect loop.** The reconnect
  delay had no lower bound, so a server that sent `retry: 0` reduced it to
  `sleep(0)`, and a server that answered 200 and closed with no events reset the
  backoff on every connect (the reset was tied to a successful connect, not to a
  delivered event) -- either one reconnected as fast as the loop could run, hammering
  the server. Every client (sync, asyncdispatch, chronos, js) now floors every delay
  at the new `minRetryMs` (default 100 ms, itself capped by `maxRetryMs`), including
  a delay the server asked for with `retry:`, and doubles the delay after any connect
  that closed without delivering an event; only a connect that delivered at least one
  event resets it to the base (#291).
- **A redirect hop that drops a streamed upload no longer sends an empty chunked
  body.** `followRedirects` threaded the async body producer into every hop, so after
  a rewrite that drops the body (303 on any verb, 301/302 off a non-GET/HEAD method)
  the next hop went out as a GET with `Transfer-Encoding: chunked` and a producer that
  was already at EOF, i.e. a lone `0\r\n\r\n` body. Harmless on the wire for a
  conformant server, but a GET with a chunked body is something intermediaries log or
  reject, and it disagreed with the sync path, which sends nothing once `bodyStream`
  is nil. The producer is now dropped with the body, so such a hop is a plain bodiless
  request on every client and over h1 and h2 alike. A 307/308 hop is unaffected: a
  non-replayable body is still never followed there, the 3xx is surfaced (#395, #295).
- **`navi/proto/ws` compiles under `nim js` again.** The module's `js` branch was
  documented as a fallback that keeps a `nim js` build compiling, but the build
  failed: `checksums/sha1` reaches `std/endians`, which is native-only (`copyMem`),
  and the frame codec's word-wise masking and unmasked-payload copy call `copyMem`
  too. The js target now hashes the handshake accept with a small pure-Nim SHA-1
  (cross-checked against `checksums` in the unit suite), masks and copies byte-wise,
  and draws its masking keys and handshake nonces from the Web Crypto CSPRNG
  (`globalThis.crypto.getRandomValues`) instead of a fixed-seed `std/random`, raising
  rather than falling back to a predictable PRNG on a runtime without it. The 8-byte
  frame length is also emitted out of a `uint64` now, since a shift past 31 is
  undefined on a 32-bit `int`. navi/js still does not use this module at runtime (the
  runtime's `WebSocket` does the framing), but js is navi's only 32-bit-`int` target,
  so `tests/js_ws_codec.nim` now runs the RFC 6455 vectors and the #285 frame-length
  guard under Node in CI, where a truncating `int` is real (#394).
- **A closing TLS connection no longer breaks the other live TLS connections on the
  same thread.** OpenSSL's error queue is per THREAD, not per `SSL`, and
  `SSL_get_error` is documented to be reliable only when that queue was empty before
  the I/O call. navi never cleared it, so the entries a teardown leaves behind (the
  decrypt error on the truncated final record after `shutdownConn`'s SHUT_RDWR, which
  the read path swallows as teardown noise, and `SSL_shutdown` in the close path) made
  the NEXT read on an unrelated, healthy connection report `SSL_ERROR_SSL` and raise
  "navi: TLS read failed" -- tearing down its h2 mux and failing every stream on it
  with "navi: http/2 connection closed". A WebSocket-over-h2 soak lost 7 of 8 live
  sockets the moment the first one closed. Every `SSL_connect` / `SSL_read` /
  `SSL_write` now clears the queue first, on all three OpenSSL-driving backends
  (sync, asyncdispatch, chronos).
- **A response `sink` now receives the body of a surfaced 301/302 redirect.** The
  delivery gate still used the old "a non-replayable 307/308 is surfaced" rule, so a
  GET with a body producer that took a 301/302 -- which `followRedirects` surfaces,
  because the hop would replay a spent producer -- had its body withheld from the
  sink. The gate now asks `redirect.preservesBody` with the hop's own verb, the exact
  condition the redirect loop breaks on (#369, #295).
- **The streamed-upload write buffer no longer exceeds `h1CoalesceSize`.** It was
  flushed only after an append pushed it past 16 KiB, so a framed chunk could reach
  almost 32 KiB and spill into a second TLS record. The send loop now flushes before
  an append that would overflow the buffer, and a producer chunk large enough to be
  framed on its own is packed into the same write as the pending bytes instead of
  costing a second one (#299).
- **HTTP/3 fallback no longer replays a request that may already have run.** A
  `QuicError` raised after the request was submitted on the h3 stream now surfaces as
  `QuicSubmittedError`; the h2/h1 fallback only fires for that case when the request
  is idempotent and replayable (no spent body producer), mirroring the h1/h2
  keep-alive-race rule. Pre-submit failures (no connection, connect failure, submit
  rejected) still fall back freely for any method. This covers the streaming-response
  paths (`stream` / SSE over h3) as well as the buffered ones: `awaitHeaders` and the
  incremental body readers are only ever reached with the stream already on the wire,
  so every failure they raise is now a `QuicSubmittedError`, and the sync and async
  `stream` legs gate their fall-through to h2/h1 on the same rule instead of retrying
  a submitted-then-reset POST (#378, #293).
- **A streamed body is no longer replayed through a 301/302 redirect.** A GET/HEAD
  carrying a body producer used to be re-issued to the redirect target with an already
  drained producer; `followRedirects` now returns the 3xx to the caller for a streamed
  body on any hop that would preserve it (301/302 for GET/HEAD, 307/308 for every
  verb), stated once in `redirect.preservesBody` (#295).
- **A caller-supplied `Content-Length` is dropped on the streamed-upload path.** h1
  emitted it next to `Transfer-Encoding: chunked` (a CL.TE smuggling ambiguity) and h2
  forwarded a `content-length` that disagreed with the DATA frames; both now strip it,
  as h3 already did (#294).
- **HTTP/1.1 request trailers are filtered like h2/h3.** `finalChunk` and the
  `Trailer:` advertisement drop forbidden names (`content-length`,
  `transfer-encoding`, `te`, `trailer`, ...); the list now lives in one place
  (`headers.isForbiddenTrailer`) shared by every transport (#296).
- **SSE: the resume id is promoted at dispatch, not at parse.** An `id:` line of an
  event that never completed (the connection dropped mid-event) no longer leaks into
  `Last-Event-ID`, which made the server resume *past* an event the app never saw. A
  bodiless `id:` event still updates the id, per WHATWG (#290).
- **SSE: a `maxSseEventBytes` breach closes the stream handle.** `feed()` raised out
  of `next()` with the connection still open on every client; the handle is now torn
  down before the error surfaces (#292).
- **WebSocket: the 64-bit frame-length guard is no longer bypassable on 32-bit
  builds.** The extended length is accumulated in `uint64` and checked before
  narrowing to `int` (#285).
- **WebSocket: `validate101` enforces the mandatory handshake tokens.** A 101 now
  needs `Upgrade: websocket`, a `Connection` field containing `upgrade`, and exactly
  one `Sec-WebSocket-Accept` (RFC 6455 4.1) (#286, #289).
- **WebSocket: the h1 upgrade request rejects CR/LF/NUL and colliding fields.** Caller
  headers (and the request target / Host) are validated, and fields that collide with
  the built-in handshake headers are dropped; the Extended CONNECT path also strips a
  stray `sec-websocket-key`/`-accept`/`http2-settings` and no longer duplicates
  `sec-websocket-version` (#288, #289).
- **WebSocket: any protocol error fails the connection.** `receive` caught only
  `WsMessageTooLarge`; a masked server frame, a bad close body or code, invalid UTF-8,
  a bad fragmentation sequence, or a decoder error (RSV bits, reserved opcode,
  oversized control frame) now sends a 1002 close, flips `open`, and tears the
  transport down before re-raising, on every client. The same teardown covers the
  two streaming-reader desync paths (`openStreamReader` / `readChunk`), so a direct
  `readChunk` caller no longer leaks the h2/h3 connection (#281, #284).
- **WebSocket: the streaming read path validates text messages as UTF-8** (RFC 6455
  8.1), carrying a code point split across frames and requiring the message to end
  on a boundary; a failure fails the connection like any other protocol error (#282).
- **WebSocket: h2/h3 Extended CONNECT accepts any 2xx**, not only 200 (RFC 8441 /
  RFC 9220) (#287).
- **WebSocket: the streaming reader validates the peer's close frame.**
  `stream()`/`readChunk` took the close frame on trust: a 1-byte body, a code that
  may never appear on the wire (1005/1006/1015, 1004, anything outside
  1000-1014/3000-4999), or a non-UTF-8 reason surfaced as a clean `wmClose` and was
  echoed back to the peer verbatim. They now run the same checks `receive` does --
  one shared `ws.parseClose` -- and fail the connection with 1002 before raising.
  A masked server frame (RFC 6455 5.1) is rejected on the streaming path too, as
  `receive` already did through `offer(rejectMasked = true)`, so a masked close can
  no longer be echoed back either; and a `WsReader` whose message was cut short by a
  rejected close reports `closeCode == closeProtocolError`, the code the connection
  was failed with. A synthetic EOF (no close frame at all) is still reported as
  1006, never validated or echoed (#283).
- **WebSocket driver hygiene:** `send`/`ping` on a closed socket raise a clear
  `IOError` instead of poking a torn-down transport; `close(code)` rejects the
  reserved codes 1005/1006/1015; the keepalive-death path drops its stale pending
  read; and a bodiless transport EOF reports 1006 (`closeAbnormal`) consistently on
  the buffered and streaming paths (#289). `WsWriter.write` (and the fin frame sent
  on block exit) raise the same `IOError` on a closed socket, and `close(code)`
  rejects a reserved code only while a close frame would actually be sent, so
  mirroring a received `m.closeCode` back on teardown stays the promised idempotent
  no-op.
- **HTTP/2 no longer sends DATA on a stream the peer has already finished, and the
  connection window is no longer leaked by it (#380).** A connection-level
  `WINDOW_UPDATE` used to flush every stream's windowed-out body bytes, including those
  queued for a stream the server had reset or answered early, so DATA landed on closed
  streams (RFC 9113 5.1 after a server RST, an 8.1 SHOULD violation after a clean early
  response). That is also the trigger class for python-h2 bug 1210, where the server
  leaks its connection receive window per swallowed frame until the connection stalls
  dead. Closing the send side now drops the queued body and marks it closed; a stream
  the server finished early with a clean response is cancelled with
  `RST_STREAM(CANCEL)` like Go `net/http`, and a peer-reset stream is not RST'd back.
- **The sync client's read timeout now fires on a TLS connection that completes the
  handshake and then goes silent (#386).** `recvSome` waited for the raw socket to be
  readable and then issued one blocking `SSL_read`. `select` reports readable the moment
  any bytes land, including a TLS 1.3 `NewSessionTicket` or a partial record with no
  application data, so OpenSSL consumed them and blocked on a fresh `recv` with
  `SO_RCVTIMEO` cleared, wedging the thread until an external watchdog killed it. The
  TLS read is now driven through `sslReadSome`, which arms `SO_RCVTIMEO` to the current
  read budget around each `SSL_read`; a lapsed receive timeout surfaces as the read
  `TimeoutError` once the budget is spent, never as a transient to spin on or as an EOF.
  A genuine `close_notify` or syscall EOF is still a clean close. The plain (non-TLS)
  path and h3, which was already bounded, are unchanged. The chaos harness's `stall`
  modes are no longer skipped on sync.
- **Keep-alive race: a request dropped before any response is now retried, following
  the same rule as Go `net/http` (RFC 9110 9.2.2).** A connection can be torn down by
  the server at any time -- an idle recycle, a GOAWAY-less close, or a freshly-opened
  connection dropped under load. navi now classifies such a failure precisely:
    - **Provably unprocessed** -- an HTTP/2 REFUSED_STREAM / above-GOAWAY signal, or a
      connection found dead *before the request was written* -- surfaces as
      `UnprocessedError` and is retried for **any** method (it definitely never ran).
    - **Ambiguous** -- the request was written but the connection closed before any
      response HEADERS -- surfaces as a new `KeepAliveRaceError` (an `IOError` subtype).
      This is retried for **idempotent** methods, or for **any** method when the request
      carries an `Idempotency-Key` (or `X-Idempotency-Key`) header vouching that a replay
      is safe. A non-idempotent request (POST/PATCH) *without* such a key is NOT
      auto-retried: once its bytes are on the wire it may already have been processed,
      and replaying could double-apply a side effect (the exact heuristic RFC 9110 9.2.2
      flags as unsafe, and which Go and undici also decline).
    - **A drop AFTER the response began** -- including a `1xx` interim response
      (100-continue / 103 Early Hints) that arrived before the connection dropped --
      stays a plain `IOError` and is never auto-retried (the peer demonstrably began
      responding).
  Previously HTTP/2 had no keep-alive-race handling at all (any close surfaced a generic
  `IOError` the retry policy would not replay even for an idempotent verb on the mux
  path), and the HTTP/1.1 pooled path over-replayed non-idempotent requests on any
  pre-response close. Covers HTTP/1.1 (sync + async) and HTTP/2 (the async mux on
  `navi/asyncdispatch` and `navi/chronos`, and the sync pooled-h2 carrier), on both the
  buffered `request()` and the streaming `stream()`/`sse()` paths. The single replay
  decision lives in one predicate (`retry.replayableAfterError`) shared by every
  reused/pooled fall-through. The classification covers the whole exchange, not just
  the header read: a failure while *writing* the request on a reused connection is the
  same ambiguous race (previously it surfaced as an unclassified transport error and
  was never replayed), an HTTP/2 request still queued behind the mux's serialized send
  chain when the connection died is provably unprocessed, and a `1xx` interim is
  tracked on HTTP/1.1 too (the parser previously discarded it, making a 103-then-drop
  look like a "no response" race). Concurrent requests failed by one HTTP/2 connection
  death now coalesce onto a single fresh connection instead of each opening (and
  leaking) its own. HTTP/3 already re-sends on a QUIC failure via its Alt-Svc
  fallback; see #378 for a related follow-up to gate that fallback for non-idempotent
  requests.

## [0.10.0] - 2026-09-15

### Added
- **WebSocket over Extended CONNECT.** `websocket()` now tunnels over HTTP/2
  (RFC 8441) when `config.http = {H2}` and HTTP/3 (RFC 9220, `-d:naviHttp3`) when
  `{H3}`, in addition to the default HTTP/1.1 Upgrade. Supported on all three native
  clients (sync, asyncdispatch, chronos); the sync h2 path uses a dedicated blocking
  h2 connection and the sync h3 path runs a background pump thread (needs
  `--threads:on`). Over h2/h3 the handshake uses the `:protocol` pseudo-header (no
  `Sec-WebSocket-Key`/`Accept`). The public API is unchanged (#190).
- **Request trailers.** `req.trailers` (a `Headers`, the same shape as `req.headers`)
  sends trailing header fields after the body: chunked transfer-encoding with a
  `Trailer` header on HTTP/1.1, and a trailing HEADERS section on HTTP/2 and HTTP/3
  (e.g. `grpc-status` for a gRPC-style request). Available on `request` and
  `buildRequest` via a `trailers` argument. A buffered body is sent chunked when
  trailers are present. Not supported on the js backend (fetch cannot send request
  trailers; setting them raises). Sync, asyncdispatch, and chronos backends (#178).
- **HTTP/3 response trailers.** `res.trailers` now also surfaces the trailing HEADERS
  section of an HTTP/3 response, matching the existing HTTP/1.1 and HTTP/2 support
  (#178).
- **WebSocket message-size cap.** `websocket(..., maxMessageBytes)` bounds a
  reassembled message across its fragments (the per-frame 64 MiB cap did not); past
  it `receive` closes with 1009 and raises `WsMessageTooLarge`. `0` (default) is
  unlimited. On `navi/js` it is a delivery-time check for parity (#180).
- **WebSocket keepalive.** `websocket(..., keepAlive)` (ms) pings after an idle
  interval while a `receive` is in progress and raises `TimeoutError` (closing the
  connection) if another interval passes with no response, so a dead peer is detected
  instead of blocking forever. `0` (default) is off; a no-op on `navi/js` (#180).
- **WebSocket message streaming.** `ws.stream()` returns a reader for the next inbound
  message consumed a frame at a time with `each`/`readChunk` (no whole-message
  buffering); `ws.stream(writer): …` (and `streamBinary`) sends a message as fragments
  via `writer.write`, closing it automatically at block exit. Mirrors HTTP
  `stream()`/`bodyStream`. On `navi/js` (which owns framing) a read yields the whole
  message as one chunk and a write buffers until the block exits (#181).
- **HTTP/2 keepalive PING.** `config.timeouts.h2KeepAlive` (default 20 s) pings an
  idle HTTP/2 connection and closes it when the peer stops answering, so a dead
  pooled connection is detected instead of wedging the next request (#232).
- **SSE idle timeout on the sync backend.** `sse(..., idleTimeoutMs)` (default 45 s)
  now also exists on the sync client, matching async: it bounds each read and each
  (re)open, so a server that sends headers then goes silent raises `TimeoutError`
  instead of hanging `next()` forever. Any received byte (including a keep-alive `:`
  comment) resets it; `0` disables it (#357).

### Changed
- WebSocket masking keys and the handshake nonce now come from the OS CSPRNG
  (`std/sysrand`) instead of a time-seeded `std/random`, matching RFC 6455 5.3's
  requirement of a strong entropy source (native backends; `navi/js` uses the
  runtime's WebSocket) (#180).
- Proxy configuration (the `config.proxy` URL and the `HTTPS_PROXY`/`ALL_PROXY`/
  `NO_PROXY` env vars) is resolved once at client construction instead of re-read
  and re-parsed on every request attempt; only the cheap `NO_PROXY` host match
  remains per request. A malformed proxy URL now raises `ValueError` when the
  client is built rather than on the first request (#361).
- Performance: fewer copies and syscalls on the SSE and streaming read paths
  (#230); multi-member gzip decoding and other hot-path items (#244, #246);
  digest and WebSocket hashing use OpenSSL EVP (hardware SHA) on Linux (#194,
  #197); WebSocket masking works word-at-a-time (#186); h2 DATA padding no longer
  costs an extra payload copy, content-encoding is resolved once per stream, and
  the streaming decoder reuses its output buffer (#307, #308, #309).
- Internal: the asyncdispatch/chronos backend twins (engine, h2mux, quic,
  middleware) were unified behind shared include fragments (#242, #248-#256), and
  two design-pattern sweeps tightened the codebase with no public API changes
  (#319-#334, #336-#353).

### Fixed
- HTTP/3: certificate verification now runs after the handshake completes (checking
  `SSL_get_verify_result`) instead of aborting the handshake with `SSL_VERIFY_PEER`.
  On a rejected certificate, OpenSSL's in-handshake abort drove ngtcp2's experimental
  OpenSSL QUIC crypto binding to over-release its crypto buffers, tripping an
  assertion (`crypto_ossl_ctx_release_crypto_data`) and killing the process instead
  of raising `QuicError`. navi now rejects an untrusted or hostname-mismatched peer
  cleanly, before any request is sent, matching the post-handshake verification the
  TCP backends already use (#179).
- SSE: reads and reconnects are bounded by `idleTimeoutMs` so a wedged stream
  raises instead of hanging forever (#229, #231), and the asyncdispatch SSE reader
  no longer grows without bound under a flooding server (#257).
- RFC frame validation is enforced for HTTP/2 frames, HPACK Huffman coding, and
  WebSocket frames, with follow-up hardening (#207, #208-#213).
- WebSocket: the h1 and h2 handshakes honor `config.timeouts.read` on all backends
  (#206), and async teardown is idempotent on close and EOF (#202).
- Correctness batch (#234-#241): streaming digest retry no longer sends
  credentials cross-origin; HPACK dynamic-table desync on reset streams;
  `Retry-After` overflow crash; redirect/digest retries replaying an exhausted
  `bodyStream`; a transport leak in `poolTransport`; rejected `Set-Cookie` still
  evicting the stored cookie; h2 GOAWAY truncating in-flight bodies; and padded
  DATA frames leaking stream window credit.
- HTTP/2 batch (#258-#266): chronos cancellation wedging the send chain;
  RST_STREAM after a complete response discarding it; aborted downloads leaving
  server-side zombie streams; leaked waiters and concurrency slots; keepalive PING
  blocked behind a stalled send; `openConnect` hanging when the peer never sends
  SETTINGS; and HPACK desync from `resetStream` during an open header block.
- HTTP/1.1 batch (#269-#273): truncated batch responses returned as complete;
  IPv6 host literals losing their brackets; lenient framing-header parsing
  (chunked substring, TE+CL, multiple/signed `Content-Length`); `Connection:
  close` on a second header line missed; and caller-supplied chunked
  `Transfer-Encoding` sending an unframed body.
- HTTP/3: buffered bodies over 64 KiB were truncated and `maxResponseBytes`
  ignored; headers/trailers over 16 KiB desynced the field parser; `awaitHeaders`
  hung on a stream reset before headers; GOAWAY is now observed (#275-#278);
  receive windows raised to fix a quinn interop stall (#187, #188); and an async
  h3 streaming OOM (#182).
- Streaming downloads (#300-#306): h3 no longer buffers the whole body in C
  memory without backpressure or cap; the `maxResponseBytes` cap applies to
  decoded output on every path (decompression bombs); sink exceptions no longer
  leak the QUIC stream; truncated compressed bodies are rejected instead of
  silently accepted; h2 receive-window overruns raise `FLOW_CONTROL_ERROR`; and
  raw (headerless) DEFLATE decodes identically buffered and streamed.
- Connection lifecycle (#311-#316): transport leaks on a failed h2 preface; dead
  h2 muxes never evicted from the client; `idleConnTimeout` gaps on the
  sync/chronos buffered and async streaming paths; a chronos double-close (double
  `SSL_CTX_free`); `close()` ignoring in-flight connects; and a swallowed
  `CancelledError` on reader join.
- `originKey` canonicalizes consistently and `resolveProxy` validates the proxy
  port (#325); plus the 0.9.0 code-review batch (#191, #193, #195, #196).
- WebSocket over HTTP/3 now honors `config.timeouts.read` (a per-read stall bound)
  and `total` (a handshake deadline); previously only `connect` applied, so a
  stalled h3 WebSocket read hung forever regardless of configured timeouts (#356).
- Async `stream()` opens (connect + TLS + request + response headers, across every
  redirect/digest hop) are bounded by `config.timeouts.total`, and the body reads
  share that same single budget, matching the sync backend's connect-time deadline.
  Previously the open phase was unbounded (#358).
- Sync and batch retries honor `config.timeouts.total` as an overall deadline:
  backoff sleeps are capped to the remaining budget and retrying stops once it is
  spent, per the documented "whole request, including retries/redirects" contract.
  Previously only the async backends enforced this (#359).
- Reused pooled connections re-apply the live `config.timeouts` (read timeout and
  the per-attempt total budget), and reused HTTP/2 connections pick up
  `config.timeouts.h2KeepAlive` changes, including enabling or disabling keepalive,
  honoring the documented live-config contract. Previously the values captured at
  connect time stuck for the connection's lifetime (#360).

### Security
- Digest auth escapes the username when building the `Authorization` header,
  closing a quoted-string injection via a crafted username (#324). See also the
  decompression-bomb caps (#301, #302) and RFC frame validation (#207) under
  Fixed.

## [0.9.0] - 2026-08-29

### Added
- **Default `User-Agent` and `Accept` headers.** Requests now send
  `User-Agent: navi/<version>` and `Accept: */*` unless the caller sets their own,
  matching Go, curl, axios, and httpx (some servers and WAFs reject a
  User-Agent-less request).
- **`res.text`**: the response body decoded to UTF-8 using the `Content-Type`
  charset (or a leading BOM, else UTF-8), covering UTF-8, ISO-8859-1, Windows-1252,
  and UTF-16. Unlike `res.body` (raw bytes), it yields correct text for non-UTF-8
  responses; an unknown charset falls back to the raw bytes.
- **Response trailers.** `Response.trailers` now surfaces the trailing header fields
  of a chunked HTTP/1.1 response and an HTTP/2 trailing HEADERS block (e.g.
  `grpc-status`); previously they were parsed and discarded.
- **SOCKS5 proxies** (`socks5://` / `socks5h://`, with optional `user:pass@`
  credentials, RFC 1928 + RFC 1929) on the sync, asyncdispatch, and chronos
  backends. Also honors the `ALL_PROXY` env var. HTTP-proxy `CONNECT` now sends
  `Proxy-Authorization` when the proxy URL carries credentials.
- **Unix domain socket transport** via `NaviConfig.unixSocket`: dial a socket path
  (e.g. the Docker daemon) instead of TCP; the URL host/port are used only for the
  Host header and TLS SNI, and proxies are bypassed. Sync/asyncdispatch/chronos on
  POSIX; the js backend raises a clear error.
- **In-memory CA bundle** (`TlsConfig.caBundle`, a PEM string) added to the trust
  store alongside the system roots / `caFile`.
- **Certificate pinning** (`TlsConfig.pinnedKeys`): SPKI SHA-256 pins (base64, HPKP
  form); the peer's public key must match a pin or the connection is rejected.
- **Custom certificate-verification callback** (`TlsConfig.verifyCallback`): a hook
  run after the built-in chain + hostname checks, receiving the peer's leaf
  certificate (DER) and returning whether to accept it.
- **Connection-pool sizing**: `maxIdleConnsPerHost` (configurable per-origin idle
  cap), `maxIdleConns` (global idle cap), and `idleConnTimeout` (evict and close an
  idle pooled connection after a lifetime, never handing out a stale one).
- **Cookie name-prefix enforcement** (RFC 6265bis 5.5): a `__Secure-` cookie must be
  Secure over a secure origin, and a `__Host-` cookie must additionally be host-only
  and scoped to `Path=/`, or it is rejected.
- HTTP/3 now carries **streamed request bodies** (`bodyStream`): an upload is pulled
  chunk by chunk over the h3 request stream (with QUIC stream flow-control
  backpressure), on the sync, asyncdispatch, and chronos backends. Previously a
  request with a `bodyStream` silently fell back to h2/h1.
- The **sync** client gains HTTP/3 `stream()` and SSE: streaming downloads and
  Server-Sent Events ride h3 (discovered via Alt-Svc, upgrading on a reconnect for
  SSE) instead of silently downgrading to h2/h1. `httpVersion` is now exposed on
  `SseStream` across all native backends.

### Fixed
- HTTP/2 and HTTP/3 now validate the response body length against a declared
  `Content-Length`: a stream that ends cleanly (END_STREAM / FIN) but delivered a
  body of a different length is rejected as malformed (RFC 9113 8.1.1 / RFC 9114
  4.1.2) rather than accepted as a complete, truncated response. HEAD responses and
  1xx/204/304 statuses (which carry no body) are exempt. HTTP/1.1 already had this
  guarantee structurally (a `Content-Length` body is delimited by the byte count),
  and `navi/js` inherits it from the `fetch` runtime.
- Premature connection close mid-body no longer produces a silent partial response.
  On HTTP/1.1 and HTTP/2, a length- or chunked-delimited response whose connection
  drops before the body completes now raises instead of returning the truncated body
  as a successful 200. This also fixes a busy-loop hang in the streaming reader
  (`readChunk`/`drain`/SSE) on such a truncated length/chunked body. Complete
  responses and read-until-close bodies are unaffected.
- HTTP/2: after a GOAWAY, the wait for in-flight streams (at or below the last
  stream id) is bounded by a generous idle grace, so a peer that sends GOAWAY and
  then neither delivers the responses nor closes can no longer hang requests
  indefinitely (previously bounded only by an optional read timeout).
- HTTP/3: a request-body producer (`bodyStream`) that raises now resets just its own
  stream instead of failing the whole QUIC connection, so one bad upload no longer
  takes down every other request multiplexed on that origin's connection.
- HTTP/1.1 keep-alive reuse is now safe *and* complete for non-idempotent methods.
  When a pooled connection fails **before any response byte** (the classic keep-alive
  race: the server closed the idle connection), the request was not processed, so it
  is now replayed on a fresh connection even when non-idempotent (POST/PATCH) --
  previously the sync backend errored out. A failure **after** the response began is
  still only retried for idempotent methods, and the async/chronos backends no longer
  fall through unconditionally (which could re-send a request the server had already
  processed). A non-rewindable streamed body (`bodyStream`) is never replayed.
- HTTP/1.1 keep-alive: a connection whose response body was not fully read is no
  longer returned to the pool. A short read (e.g. the peer closing a keep-alive
  connection mid-body, which the async `SSL_set_fd` path surfaces as an EOF) left
  the unread body bytes on the wire; reusing that connection then parsed the stale
  body as the next response's status line, corrupting its version/status. `keepAlive`
  now requires the response to be fully consumed before the connection is pooled.
- HTTP/3: a streamed upload that exceeded a stream's QUIC flow-control window
  stalled (the driver treated `STREAM_DATA_BLOCKED` as fatal and never resumed the
  stream when the window reopened). The connection driver now blocks/unblocks the
  stream correctly and drains all queued datagrams per I/O cycle, so large uploads
  progress at full speed.

## [0.8.0] - 2026-08-28

Theme: HTTP/3 across the async backends, the chronos client's move to full OpenSSL
TLS + HTTP/2 parity, batteries-included middleware, and a live-mutable client
config.

### Added
- **HTTP/3 (QUIC)** on the asyncdispatch and chronos backends, opt-in via
  `-d:naviHttp3`: buffered requests, pull-based streaming downloads, and SSE now
  ride genuine h3 (previously h3 was buffered-`request()`-only, and `stream()` /
  `sse()` silently fell back to h2). Transparent per-connection stream
  multiplexing, `Alt-Svc: h3` upgrades, and per-stream reset/abort handling.
  Requires ngtcp2, nghttp3, and OpenSSL >= 3.5 (#160, #161, #162).
- Batteries-included middleware, imported to match your client: `navi/mw` (sync),
  `navi/asyncdispatch/mw`, `navi/chronos/mw`, `navi/js/mw`. Factories:
  `cache` (an RFC 9111 response-cache subset -- freshness + ETag/Last-Modified
  revalidation over an in-memory `CacheStore`), `rateLimit` (token bucket) and
  `concurrencyLimit` (in-flight cap; native async backends), and `bearer` / `basic`
  auth helpers. Add them to `config.middleware`; they wrap buffered
  `request()` calls (not `stream()`/`sse()`).
- The chronos client reaches full TLS parity with the sync and asyncdispatch
  clients: **HTTP/2** (ALPN-negotiated, with transparent stream multiplexing),
  **TLS 1.3**, **cipher selection**, **mutual TLS** (client certificates in every
  format: PEM, encrypted PEM, PKCS#12, DER, in-memory), and **TLS session
  resumption**. It now runs OpenSSL over its chronos transport instead of the
  bundled BearSSL.

### Changed
- `client.config` is now a mutable, live view of the client's configuration
  (previously read-only). Reconfigure a running client in place, e.g.
  `client.config.headers["authorization"] = "Bearer " & tok`; changes apply from
  the next request on. Exceptions: `tls`, `http`, and `proxy` are bound when
  connections open, so change those before the first request, via a new client,
  or `extend`. `newNavi` now always builds a fresh TLS session cache, so cloning a
  client's config (`newNavi(other.config)`) yields a fully independent client
  rather than one silently sharing the original's session cache.
- The chronos client's TLS is now OpenSSL (previously BearSSL). As a result,
  `https` on `navi/chronos` requires a `-d:ssl` build (it links OpenSSL, like the
  sync and asyncdispatch clients); plaintext `http` is unaffected. Setting
  `tls.ciphers`/`tls.cipherSuites` or `minVersion = tls13` on chronos is now
  honored rather than rejected.

### Fixed
- Cookie jar: replayed cookies are now ordered per RFC 6265 5.4 (cookies with
  longer, more specific paths are sent before shorter ones; cookies with
  equal-length paths keep their creation order). Previously they were emitted in
  storage order, which could send a less-specific duplicate first.
- chronos: disable Nagle on connect (matching the sync and asyncdispatch
  backends). A streamed upload's trailing partial segments were stalling on
  delayed-ACK (~40ms each), collapsing chronos upload throughput by ~10x versus
  the other backends (#167).
- HTTP/2: correct GOAWAY handling. Only streams the server never processed
  (id > last-stream-id) are failed and retried; an in-flight, already-processed
  stream is no longer failed un-retryably, and no new stream is opened after a
  GOAWAY (which had raised a PROTOCOL_ERROR under connection recycling) (#163).
- HTTP/3: credit the DATA payload to QUIC flow control, fixing a connection-level
  receive-window leak that wedged a long-lived h3 connection after ~1 MiB
  cumulative (surfaced as SSE freezing after ~36 reconnects) (#161).
- SSE (asyncdispatch): fix a use-after-free when a stream was closed while a read
  was parked in `sslRead` (the SSL was freed under the parked read, segfaulting at
  teardown), and stop a closed stream from transparently reconnecting (#159).

## [0.7.0] - 2026-08-18

Theme: faster and more resilient connection setup: one shared TLS context per
client, and Happy Eyeballs address racing on every native backend.

### Added
- Happy Eyeballs (RFC 8305) address racing now runs on the asyncdispatch and
  chronos backends too, not just sync. A client interleaves the resolved address
  families and races the connection attempts staggered by ~250ms, so a slow or
  blackholed address no longer stalls the connect until it times out. Handshake-
  aware fallback (drop a TLS-failing address and re-race the rest) is included on
  all three native backends.

### Changed
- Performance: the OpenSSL backends (sync, asyncdispatch) build one shared
  `SSL_CTX` per client and reuse it for every connection, instead of constructing
  and freeing a fresh context (parsing the trust store, wiring verification, ALPN,
  and version/cipher bounds) on each one. Cold, unpooled requests are ~14 to 20%
  faster since that setup is no longer repeated per handshake; the pooled path is
  unchanged. Session resumption is now armed once when the context is built.

## [0.6.0] - 2026-08-16

Theme: security and robustness hardening from a package-wide review, plus the
removal of the last pre-1.0 legacy field.

### Security
- Bound decompression on the buffered path: `maxResponseBytes` is now enforced
  *during* gzip/deflate/brotli/zstd decode, so a compression bomb is aborted
  mid-inflate instead of being fully materialized before the cap was checked.
- HTTP/2: reject a short `WINDOW_UPDATE` / `GOAWAY` frame (was an out-of-bounds
  read / crash), and treat an oversized `WINDOW_UPDATE` increment or
  `SETTINGS_INITIAL_WINDOW_SIZE` as a `FLOW_CONTROL_ERROR` (RFC 9113).
- WebSocket: reject a 64-bit frame length with the high bit set or over a 64 MiB
  cap, instead of crashing on the negative allocation.
- Digest auth is now origin-bound: a 401 Digest challenge is only answered on the
  origin the credentials were configured for, so digest credentials are not sent
  to a cross-origin redirect target (matching `Authorization` stripping).
- Reject CR/LF/NUL in request header names/values and the target host (request
  smuggling / header injection).
- SSE: bound a single event/line to 16 MiB and ignore an out-of-range `retry:`
  value, so a hostile stream cannot exhaust memory or crash the parser.
- Pooled keep-alive reuse no longer replays a non-idempotent request (POST/PATCH)
  on a fresh connection when the reused connection failed after the request may
  have been processed.
- A request with a streamed body (`bodyStream`) is no longer retried: its producer
  cannot be rewound, so a replay would have sent a truncated body.
- TLS to an IP-literal host now verifies the certificate's iPAddress SAN
  (`X509_check_ip`) instead of skipping the identity check, so a chain-valid
  certificate for a different name is no longer accepted for an IP target.

### Fixed
- HTTP/2 mux: release a concurrency slot when a streaming download completes (and
  on GOAWAY), fixing a deadlock where requests queued at `MAX_CONCURRENT_STREAMS`
  could hang.
- HTTP/3: a stream reset/abort now completes its waiter (and raises) instead of
  hanging until the connection closes.
- A malformed or out-of-range URL port (e.g. from a crafted redirect `Location`)
  now raises a clear `ValueError` instead of a cryptic integer-parse crash.

### Removed
- The legacy `NaviConfig.timeout` field. Use `timeouts.total` for the overall
  request deadline (`timeouts.connect` and `timeouts.read` bound the individual
  phases). Breaking; pre-1.0.

## [0.5.0] - 2026-08-10

Theme: Server-Sent Events as a first-class primitive across every backend, plus
the leak- and sanitizer CI matrix that hardens it.

### Added
- Server-Sent Events: `sse()` opens and validates a `text/event-stream` (a
  non-200 or wrong content type fails fast) and returns an `SseStream`, consumed
  with `next` (returns `none` at end) or the break-friendly `each` loop. Available
  on all four backends (#116, #118, #119).
- Transparent SSE reconnection: on a drop the stream resends `Last-Event-ID` and
  honors the server's `retry:` with exponential backoff up to `maxRetryMs`, unless
  `reconnect = false`; `lastEventId()` exposes the resume point. `verb`/`body`/
  headers enable POST-SSE and auth, which the platform `EventSource` cannot do.
  `close()` disposes the stream's dedicated client and its pool (#120).
- Strict sans-io SSE parser (`SseParser`) implementing the WHATWG
  `text/event-stream` grammar, reusable independent of transport (#116).
- `readChunk` pull primitive on `StreamResponse`: pulls the next decoded chunk and
  returns `""` at end (`navi/js`: an empty seq), returning the connection to the
  pool exactly as `drain` does. It is the break-friendly pull form the SSE reader
  builds on; `drain`/`each` remain the push form (#117).
- CI: a per-backend, per-scenario leak-check and sanitizer matrix. Valgrind
  memcheck with file-descriptor-leak detection (`--track-fds`) and ASan/UBSan
  across the sync/asyncdispatch/chronos backends, plus a Node heap- and
  fd-growth check for `navi/js`, over http1, http2, up/down streaming (compressed
  and not), SSE, and WebSocket (#122).

### Docs / tests
- Dockerized SSE reconnection demo with a `nimble` task and a CI check (#121); an
  SSE reconnect interop harness (#120).
- TESTING.md documents the leak/sanitizer matrix (#122).

## [0.4.0] - 2026-08-10

Theme: a full streaming stack (both directions, all backends) and the memory- and
shutdown-correctness fixes it surfaced.

### Added
- Pull-based streaming downloads: `stream()` returns a headers-first
  `StreamResponse` handle, consumed with `each`/`drain`/`close`, across all four
  backends. Each chunk is moved (no copy) from navi's read buffer (#108).
- Cooperative backpressure for streamed responses: awaiting the consumer stalls
  the peer instead of buffering. Over HTTP/2 this is a gated receive window
  replenished per consumed chunk, so a slow reader stalls only its own stream
  (#103, #104, #105, #106).
- Streaming request bodies (`bodyStream`) over HTTP/2, including the async mux;
  buffered on `navi/js` for cross-backend parity (#96, #98, #101).
- Concurrent-streaming interop as a one-command Dockerized task
  (`nimble streamConcurrent`): 50+ simultaneous uploads and downloads multiplexed
  over one h2 connection, verified by SHA-1 (#110).
- CI: four file-streaming checks (http1/http2 x upload/download) (#99) and a
  private-CA (`TlsConfig.caFile`) verification check on the sync backend (#92).
- Self-verifying file-streaming examples and a Dockerized FastAPI h2 demo
  (#97, #98).

### Changed
- **Breaking:** the free `stream(url, sink)` is removed; use
  `stream(url).drain(sink)` or the `each` template. The pull API does not throw on
  non-2xx (inspect `status`) and is not run through middleware (#108).
- **Breaking:** async response sinks take navi's native body type (`string`) and
  are handed each chunk by move rather than copy; `navi/js` keeps `seq[byte]`
  (its bytes come from a JS `Uint8Array`) (#106).

### Fixed
- HTTP/2 mux shutdown crash: `close()` now joins the background reader (via a
  socket shutdown + a `readerDone` future) instead of closing the transport out
  from under it, which orphaned the reader and segfaulted at teardown (#109).
- Sync client leaked idle pooled connections (and their ~85 KB OpenSSL contexts)
  when collected without `close()`; a `=destroy` leak-guard now closes them (#112).
- `StreamResponse` handles leaked their fields: a custom `=destroy` suppresses
  Nim's field destruction, so each handle leaked its header snapshot, parser, and
  key. Fixed by isolating the connection backstop in a small guard type so the
  handle needs no `=destroy` (#113).
- chronos: pass a `Duration` to `withTimeout`, dropping a deprecation warning
  (#94).

### Docs / tests
- TESTING.md records the streaming coverage matrix and backpressure tests
  (#102, #107); the valgrind harness now exercises `stream()` so this leak class
  is covered (#113).
- Unit tests renamed to the `<subject> should <effect>` convention (#93) and every
  previously check-less test now asserts on the raised error (#95).

## [0.3.0] - 2026-08-04

### Added
- TLS min/max version pinning (#85) and cipher-suite selection (#87).
- TLS session resumption across connections (#81).
- Happy Eyeballs (RFC 8305) address racing and handshake-aware address fallback
  on the sync backend (#86, #76).
- Per-phase timeouts: connect / read / total deadlines (#84).

### Changed
- **Breaking:** `Navi` is a `ref object` again, with `newNavi` restored (#74).
- **Breaking:** `newNaviConfig`/`newNavi` renamed to `initNaviConfig`/`initNavi`
  (#73).
- Performance: the sync and asyncdispatch backends now own the socket and drive
  the TLS handshake directly instead of going through `std/net`/`asyncnet`,
  cutting per-connection overhead (#80, #82). First-party `SSL_CTX` builder folds
  ALPN and credentials (#75). `NaviContext` holds the client by ref (#77).

### Fixed
- Security: HPACK decode is bounded to prevent a decompression-bomb DoS (#78).

### Docs / bench
- Added SECURITY.md (#90) and the TESTING.md test registry (#88).
- Dockerized multi-client benchmark (navi vs std/httpclient, Go, Rust) with
  Node.js and Python (requests) clients added (#79, #83).

## [0.2.0] - 2026-07-27

### Added
- Client certificates (mTLS) from encrypted PEM, DER, PKCS#12, and in-memory PEM
  (#70).

### Changed
- Retry policy: `backoffCap` renamed to `maxDelay` (#71).

### Fixed
- Sync backend read-timeout bug (#68).

### Tests
- Local httpbin interop behind Caddy (methods, auth, cookies, streaming) (#69) and
  multi-server + live interop suites (#68).

## [0.1.0] - 2026-07-27

Initial release: a batteries-included HTTP client for Nim with a uniform API
across four backends.

### Added
- **Backends:** sync (OpenSSL), asyncdispatch (OpenSSL), chronos (BearSSL), and
  js (`fetch`), sharing one API. The async entries fall back to `navi/js` under
  `nim js` (#59).
- **HTTP/2:** a sans-io implementation (frame layer, HPACK core + Huffman,
  connection driver), ALPN negotiation, send/receive flow control, CONTINUATION
  frames, `MAX_CONCURRENT_STREAMS` handling, frame-padding stripping, a
  shared-connection async multiplexer, and a multiplexed parallel batch API
  (#54 and the h2 series).
- **HTTP/1.1** request/response with an incremental parser.
- **TLS:** verification on by default; client certificates (mTLS) on the OpenSSL
  backends; chronos custom-CA verification (`TlsConfig.caFile`).
- **Auth:** basic, bearer, and Digest (RFC 7616/2617) with SHA-256 and strongest-
  offered-algorithm negotiation.
- **Cookies:** a per-client jar (RFC 6265; Max-Age and Expires), plus an opt-in js
  cookie jar for runtimes without a cookie store (#47).
- **Decompression:** gzip, deflate, brotli, and zstd, incremental for HTTP/1.1,
  with brotli/zstd loaded lazily.
- **Middleware:** onion-style middleware (replacing lifecycle hooks) that can wrap,
  short-circuit, or observe a request (#48, #53).
- **Ergonomics:** query params (accepts `Table`/`OrderedTable`/bare `{}`),
  cancellation tokens, configurable retry with backoff, response size cap,
  request timeouts, a multipart/form-data helper, http/https proxy support, an
  `options()` verb shortcut, and a cached `res.data` accessor.
- **WebSocket:** RFC 6455 client on all four backends.
- **Connection pooling / keep-alive** with automatic retry on a stale pooled
  connection.

### Security
- TLS certificates verified by default; HPACK bounds, negative `Content-Length`
  rejection, chunk-size bounds, and malformed-input rejection instead of crashes.

[Unreleased]: https://github.com/cryo2010/nim-navi/compare/v0.11.0...HEAD
[0.11.0]: https://github.com/cryo2010/nim-navi/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/cryo2010/nim-navi/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/cryo2010/nim-navi/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/cryo2010/nim-navi/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/cryo2010/nim-navi/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/cryo2010/nim-navi/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/cryo2010/nim-navi/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/cryo2010/nim-navi/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/cryo2010/nim-navi/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/cryo2010/nim-navi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/cryo2010/nim-navi/releases/tag/v0.1.0
