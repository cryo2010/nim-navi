# Fuzzing navi

A fuzzer feeds a piece of code with mutated inputs and keeps each one that reaches something new.
Most of what navi reads comes from a server that may be hostile or broken, so each parser has a
target here. A target does more than wait for a crash: it states what must hold for *any* input,
for example that a response does not depend on how TCP cut it into pieces.

| group | target | code under test | what must hold |
| --- | --- | --- | --- |
| `http1` | `h1` | HTTP/1.1 response parser | in one piece, in many and streamed give the same response; one framing, and the length that it declares; reuse only when nothing is in doubt or left over; body cap; no control characters in fields |
| `http2` | `frame` | frame decoder | the split does not matter; frames encode back to the input |
| | `hpack` | HPACK decoder, over several blocks | size limits; a skipped block leaves the same table; round trip |
| | `huffman` | HPACK Huffman coding | round trip; one coding per string |
| | `h2conn` | `H2Conn`, valid responses only | the exact response comes out, whatever the padding, interim responses and splits |
| | `h2raw` | `H2Conn` against a hostile server, with several streams, uploads and cancels | what the books of a strict server say, see the top of `fuzz_h2raw.nim`: among others credit both ways, whose bytes go where, what must fail the connection, and that the next request still works |
| | `h2mux` | the shared HTTP/2 connection of asyncdispatch, over a local socket, with concurrent requests, uploads, downloads, tunnels and cancels | see the top of `fuzz_h2mux.nim`: every call ends, nothing stays registered, no descriptor stays open |
| `ws` | `ws` | WebSocket frames, messages and the handshake response | the split does not matter; read whole or in pieces gives the same messages; what RFC 6455 forbids is refused; `maxMessageBytes`; text is UTF-8 |
| `sse` | `sse` | event-stream parser | the split does not matter; the events of the WHATWG algorithm; a reconnect keeps the id and the delay only |
| `fields` | `url` | URLs and redirects | what is sent has no blank or control character and reads back as the same; redirects lead where RFC 3986 says; no credentials to another origin |
| | `cookies` | the cookie jar | a cookie goes to its host and path, and to nobody else; `Secure` and the name prefixes; what ends is gone; limits |
| | `values` | single field values: Alt-Svc, digest challenges, dates, seconds, charsets, codings | results in range; the digest answer, computed again; valid UTF-8 |
| | `request` | requests, handshakes and multipart bodies made of hostile values | a strict reader sees one request with the fields that were given, or navi refuses |
| `decode` | `decode` | gzip, deflate, br, zstd, also stacked | the split does not matter; `maxResponseBytes`; what the real compressors make comes back, also in several members, and a cut body does not pass |
| `clients` | `client` | the whole navi/asyncdispatch client against a scripted HTTP/1.1 server: requests, streams, event streams, WebSockets, redirects, cookies, retries, the pool | see the top of `clientscript.nim`: every call ends with an answer or a documented error, nobody gets the bytes of another request, no credentials go to another host |
| | `client-chronos` | the same for navi/chronos | the same |
| | `proxy` | CONNECT and SOCKS5 replies | the proxy gets exactly the bytes of the RFCs; the tunnel starts at exactly the right byte; no injection |
| | `cache` | the response cache | no answer for another URL, other credentials or another `Vary`; none that is stale or was changed; limits |
| `http3` | `h3` | `h3client.cpp` with the real nghttp3, against a hostile server: streams, uploads, tunnels and cancels | see the top of `fuzz_h3.cpp`: among others, the split does not matter, credit is conserved, and the error of one response leaves the others alone |

Besides, every target fails on a `Defect`, an ASan or UBSan report, 10 seconds without an end, 2 GB
of memory, and an exception of a type that navi does not document for bad input. `h2mux` and the
clients are fuzzed without four checks of UBSan, which are too slow there (see `run.sh`); a replay
has them all.
`targets.txt` is the list that the runner, `nimble` and CI use.

`h3` is C++, and leaves out QUIC itself, since a fuzzer cannot get through the encryption:
functions of its own take the place of ngtcp2's. So a full congestion or connection window, the
server closing the connection, socket errors and timeouts do not occur there; for those there are
the tests in `tests/interop/http3`. It has LeakSanitizer as well, and an image of its own, the
`fuzz` stage of `tests/interop/http3/Dockerfile`. `nimble fuzz` runs the targets of each image in
turn.

Not covered here: the parsers inside OpenSSL, ngtcp2 and nghttp3, which are fuzzed upstream, and
load, timing and leaks over hours, which are the job of `tests/stress`.

navi/js shares `ws`, `sse`, `url`, `cookies` and `values` (`js` in `targets.txt`), but its `int` has 32 bits:
`tests/fuzz/node.sh` replays their seeds and corpus under Node.

## Run

Docker is needed, because the fuzzer's runtime does not come with macOS's clang.

```
nimble fuzz                                      # every target, 60 s each
nimble fuzzHttp2                                 # one group; also fuzzHttp1 and fuzzClient
NAVI_FUZZ_TARGET=h1,hpack NAVI_FUZZ_SECONDS=3600 NAVI_FUZZ_JOBS=4 nimble fuzz
```

| setting | values | default |
| --- | --- | --- |
| `NAVI_FUZZ_TARGET` | targets, groups, comma-separated, or `all` | `all` |
| `NAVI_FUZZ_SECONDS` | per target | `60` |
| `NAVI_FUZZ_JOBS` | worker processes per target | `1` |
| `NAVI_FUZZ_INTENSITY` | `light`, `normal`, `deep` | `normal` |
| `NAVI_FUZZ_MODE` | `run`, `replay`, `merge`, `coverage`, `minimize` | `run` |
| `NAVI_FUZZ_SEED` | libFuzzer's random seed. One worker, the same seed and the same corpus make the same inputs, as far as the time goes; to repeat a finding, replay its file | random |
| `NAVI_FUZZ_INPUT` | the file for `minimize`, or the only one for `replay` | |
| `NAVI_RUN_ID` | tells runs at the same time apart | the process id |

**How long, and how hard?** What counts is time x workers, but with diminishing returns: the
corpus is kept in `tests/fuzz/corpus/`, and the next run goes on from there, so an hour a day
finds more than one long run. When `cov:` in the output has stopped growing, more time will not
help much. The intensity stands for the technical settings:

- `light`: inputs up to 1 KiB. A quick look, and what PRs get.
- `normal`: up to 4 KiB, and the fuzzer also follows comparisons ("value profile"), which gets it
  past magic numbers and lengths.
- `deep`: three rounds of a third of the time each. As `normal`, then inputs up to 64 KiB, then a
  build without sanitizers, which has only Nim's own checks but runs many more inputs. For a soak
  before a release.

The modes:

- `replay` runs the seeds and the corpus once, with any C compiler. No Docker needed on Linux:
  `NAVI_FUZZ_MODE=replay tests/fuzz/run.sh base`. (`h3` needs its image, for the libraries.)
- `merge` shrinks the corpus to the inputs that matter.
- `coverage` writes a report to `tests/fuzz/coverage/<target>/index.html`. Code that no input
  reaches is where the target, its seeds or its dictionary need work.
- `minimize` makes a failing input as small as it can.

## Results

Each target ends with one line, and the run with another:

```
== fuzz h1: ok ==
== fuzz h2raw: FINDING tests/fuzz/findings/h2raw/crash-981f94b7... ==
== fuzz: FAILURES in h2raw ==
```

`NO RUNS` and `ERROR` mean that the run itself is broken, a target that does not compile for
example, or that `minimize` got an input that does not fail. All is well only with
`== fuzz: all targets ok ==`; with two images, each has a line like it before
(`== fuzz h3: all targets ok ==`). **Do not use the exit code of
`nimble fuzz`**: nimble drops it (nim-lang/nimble#1802). That of the container is right:

```
docker build -f tests/fuzz/Dockerfile -t navi-fuzz .
docker run --rm -e NAVI_FUZZ_SECONDS=60 navi-fuzz h2raw

docker build --target fuzz -f tests/interop/http3/Dockerfile -t navi-fuzz:h3 .
docker run --rm -e NAVI_FUZZ_SECONDS=60 navi-fuzz:h3 h3
```

## When something is found

The stack trace is in the output above the verdict. From CI, unpack the artifact into
`tests/fuzz/findings/` first. Then:

```
NAVI_FUZZ_TARGET=h2raw NAVI_FUZZ_MODE=replay   NAVI_FUZZ_INPUT=tests/fuzz/findings/h2raw/crash-981f... nimble fuzz
NAVI_FUZZ_TARGET=h2raw NAVI_FUZZ_MODE=minimize NAVI_FUZZ_INPUT=tests/fuzz/findings/h2raw/crash-981f... nimble fuzz
```

Decide first whether navi is wrong or the target asks for something that navi never promised. For
a bug in navi, add a unit test, and commit the minimized input to `tests/fuzz/seeds/<target>/` under
a name that says what it shows: every PR replays it from then on.

In Claude Code, `/navi-fuzz Fuzz http/2 for 2 hours, deep` does all of this, fixes included.

## CI

- **Every PR** (`ci.yml`): `replay <target>` runs the seeds and the nightly corpus under ASan and UBSan with GCC, and
  `fuzz <target>` fuzzes for 120 s at `light`, from the corpus of the nightly runs.
  Of `h3` only the seeds are replayed, in the HTTP/3 job, which has the libraries.
- **Every night** (`fuzz.yml`, also by hand): an hour per target with 4 workers at `normal`. The
  corpus is kept in the Actions cache; if GitHub drops it, the next run starts from the seeds. Each
  job uploads its findings and a coverage report. For a failed job of `main`, `issues.sh` opens the
  issue `Nightly fuzz: <target>`, or comments on it while it is open. Close it with the fix.
- `selftest.sh`, in both, plants one bug of each kind and shows that the runner reports it.
- `node.sh` replays under Node: the seeds on every PR, the whole corpus every night.

## Add a target

1. Write `fuzz_<name>.nim`: `include ./fuzzlib`, then `fuzzMain:` with a body that uses `input`.
   Catch only the exception types that are documented for bad input. `Cursor` reads the input as a
   script, `slices` cuts data into pieces. A dash in the name is an underscore in that of the file.
   A target with an event loop has its server in `localpeer.nim`, and a `fuzz_<name>.nims` that
   includes `eventloop.nims`, which makes it several times faster.
   In C++ it is `fuzz_<name>.cpp` with `fuzzlib.h` and `fuzz_one`.
2. Add a line to `targets.txt`, a few inputs in `seeds/<name>/`, and for a text format its keywords
   in `dict/<name>.dict`.
3. Show that it can fail: break the code under test in a copy, and see that the target reports it.
4. Look at the coverage report.
5. Add the target to the table above, and for the base image its `fuzz <name>` check to `.github/workflows/skip-ci.yml`
   and then to the required checks.

## History

- `request` found that an empty `Transfer-Encoding` made a streamed upload unframed (#685), and that
  a WebSocket over HTTP/2 or HTTP/3 sent header fields that those forbid (#684).
- `request` found that `Connection: content-length` went out with a form feed behind it (#690).
- `url` found that an IPv6 host could have a leading zero in its IPv4 part (#686).
- `h3` found that a field too large for nghttp3 took with it what had come before it in the same
  packet, such as the whole head and body of a response (#692); that a request stayed behind
  when a body before it had nothing to send (#693); and that a reset could hide that the response
  was too large (#694). Regression tests: `testLargeField`, `testRefusedBody` and `testErrors` in
  `tests/interop/http3/hostile_test.nim`.
- `hpack` found an `IndexDefect` and an `OverflowDefect` on truncated and oversized integer and
  string fields, with which a hostile peer could crash the client. Regression tests:
  `tests/test_h2_hpack.nim`.
- `client` found that the cookie jar kept a cookie with a control character, with which a server
  could make the other hosts of its domain refuse the client. Regression test:
  `tests/test_cookies.nim`.
- `client-chronos`, built without `-d:ssl`, found that a redirect to https over a Unix socket left
  the connection open. Regression test: `tests/test_no_ssl_chronos.nim`.
