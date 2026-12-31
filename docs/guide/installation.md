---
description: "Install navi and the system libraries it uses on Linux, macOS and Windows."
---

# Installation

navi needs Nim 2.2.10 or later. Prefer 2.2.12 or later for a long-running program that uses
the asyncdispatch or chronos client: with 2.2.10 each failed request
[leaks 1 to 3 KB](https://github.com/nim-lang/Nim/issues/23615), because of a compiler bug. An answer
that raises `HttpError` leaks its whole body as well, so the server decides how much. If you have to stay on
2.2.10, set [`throwHttpErrors = false`](/guide/errors#handling-status-codes-yourself), which leaks nothing.

```sh
nimble add navi
```

Compile your program with `-d:ssl` to use https:

```sh
nim c -r -d:ssl app.nim
```

::: tip These docs follow the development branch
Anything listed under "Unreleased" in the
[changelog](https://github.com/cryo2010/nim-navi/blob/main/CHANGELOG.md) is not in the latest tagged
release yet.
:::

## Dependencies

| Dependency | Needed for |
| --- | --- |
| [`checksums`](https://github.com/nim-lang/checksums) | Always. MD5 and SHA-256 for Digest auth. It is navi's only required Nim package, and nimble installs it for you. |
| OpenSSL 3 | https on the three native clients. See [OpenSSL](#openssl) below. |
| `chronos` >= 4.0 | Only `import navi/chronos`. Add it to your own project. |
| `libbrotlidec`, `libzstd` | Optional. They decode `br` and `zstd` responses and load only when a server sends one. |
| ngtcp2, nghttp3, OpenSSL >= 3.5 and a C++ compiler | Only a [`-d:naviHttp3`](#http-3) build. |

`import navi/js` needs nothing beyond Nim and `checksums`. Compile with `nim js` and run in a browser or on Node 18+.
There is no `-d:ssl`, since the runtime handles TLS.

## OpenSSL

### Linux

navi finds the distribution's OpenSSL 3 by name. A slim image may lack its runtime package:

::: code-group

```sh [Debian / Ubuntu]
apt-get install libssl3      # libssl3t64 on Ubuntu 24.04 and later
```

```sh [Fedora]
dnf install openssl-libs     # openssl3-libs on Fedora 45 and later
```

```sh [Alpine]
apk add libssl3
```

:::

::: warning OpenSSL 4
Nim's `std/openssl` does not load OpenSSL 4 (`libssl.so.4`), which is the default on Fedora 45. Without
a 3.x runtime a program exits at start with `could not load: libcrypto.so(...)` (or `libssl.so`).
:::

### macOS

Install OpenSSL 3 with Homebrew or MacPorts. No `nim.cfg` or environment variable is needed.

::: code-group

```sh [Homebrew]
brew install openssl@3
```

```sh [MacPorts]
sudo port install openssl3
```

:::

Nim finds OpenSSL by name, which on its own lands on Apple's LibreSSL. navi records the Homebrew (both
prefixes) and MacPorts OpenSSL 3 directories in the binary as rpaths, so the same name finds OpenSSL 3
instead.

- **Without OpenSSL 3** a Mac keeps running on LibreSSL, with TLS 1.2 at most. There navi itself refuses
  a wrong name, a client certificate request from a wrong server, and MD5, SHA-1 or short-key chains.
- **Another directory**: set `NAVI_OPENSSL_DIR` at build time to prefer one that holds
  `libssl.3.dylib`, or build with `-d:naviNoOpenSSLRpath` to opt out.
- **Intel Macs** have limited support; CI tests Apple Silicon. See
  [TESTING.md](https://github.com/cryo2010/nim-navi/blob/main/TESTING.md#macos).

::: details Notarized apps and static libraries
**Hardened runtime and notarized apps**: library validation refuses a Homebrew-signed OpenSSL, so such a
binary silently uses LibreSSL. Add the `com.apple.security.cs.disable-library-validation` entitlement,
or bundle OpenSSL in the app and sign it with your own identity.

**`--app:staticlib`** has no link step, so the host application must add the rpath
(`-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib`) itself.
:::

### Windows

The DLL names decide which OpenSSL is loaded. Nim's default 64-bit list names only the end-of-life 1.1
pair, so select 3.x in your app's `nim.cfg`:

```ini
-d:sslVersion=3-x64
```

Nim's Windows distribution bundles OpenSSL 1.1 and a **32-bit** `zlib1.dll`, neither of which serves an
x64 build. Install these 64-bit libraries from MSYS2 (`mingw-w64-x86_64-*`) or vcpkg, and put them on
`PATH`:

- `libssl-3-x64` and `libcrypto-3-x64`
- `zlib1`
- `libbrotlidec` and `libzstd` (optional)

MSYS2's current `openssl` package is 4.x (`libssl-4-x64.dll`), which Nim's `std/openssl` does not target.
Take a 3.x release from vcpkg, or the 3.x build from the MSYS2 archive, as navi's CI does:

```sh
pacman -U https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-openssl-3.6.5-1-any.pkg.tar.zst
```

::: warning CA certificates
On Windows, `std/net` finds CA certificates only by locating a file named `cacert.pem` beside the
executable or on `PATH`. There is no system trust-store fallback.
:::

## HTTP/3

HTTP/3 is opt-in. It works on the sync, asyncdispatch and chronos clients:

```sh
nim c -r -d:ssl -d:naviHttp3 app.nim
```

The build locates ngtcp2, nghttp3 and OpenSSL >= 3.5 with `pkg-config`, and needs a C++ compiler.

- **Linux**: Debian 13, Ubuntu 25.10, Fedora 43 and Alpine 3.22 ship OpenSSL >= 3.5. On older releases,
  build OpenSSL, ngtcp2 and nghttp3 into a prefix and put their `lib/pkgconfig` on `PKG_CONFIG_PATH` at
  build time. navi records those library directories in the binary, so it runs without `LD_LIBRARY_PATH`.
- **macOS**: also run `brew install libngtcp2 libnghttp3`. navi adds the keg-only OpenSSL 3's `pkgconfig`
  directory to its own `pkg-config` calls, so no `PKG_CONFIG_PATH` is needed.

The flag is the opt-in: once it is set, every client that leaves `config.http` alone upgrades to HTTP/3
when a server offers it. See [HTTP/2 and HTTP/3](/guide/http2-and-http3#http-3).
