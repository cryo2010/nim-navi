## Where the program looks for OpenSSL (and, in a `-d:naviHttp3` build, the h3
## stack) at run time. Imported by every module that reaches OpenSSL, so it
## applies to any program that imports navi, with nothing in the program's own
## nim.cfg.
##
## `std/openssl` dlopens libssl / libcrypto by bare name. On macOS no OpenSSL 3
## is on dyld's default search path: Homebrew's `openssl@3` is keg-only under
## `<prefix>/opt/openssl@3/lib`, `/opt/homebrew/lib` was never searched, and
## modern dyld does not fall back to `/usr/local/lib` either. So the by-name load
## binds Apple's LibreSSL from the shared cache. A bare-name dlopen does search
## the executable's LC_RPATH entries (dyld since macOS 10.15, `man dlopen`), so
## this records the usual OpenSSL 3 directories as rpaths. One that does not
## exist is skipped at run time, so a machine without OpenSSL 3 keeps the
## LibreSSL fallback it always had, and a binary built on one Mac finds the
## library on another. dyld also skips a file of the wrong architecture, so both
## Homebrew prefixes are listed on both CPUs (Rosetta, universal builds).
##
## Only directories that hold OpenSSL alone go in: an rpath serves every
## bare-name dlopen in the process, so a shared directory such as
## `/opt/homebrew/lib` or `/opt/local/lib` would also redirect zlib and friends.
## That is why MacPorts is named by its `libexec/openssl3` directory.
##
## Linux finds `libssl.so.3` by name already. There, and on macOS, a
## `-d:naviHttp3` build adds the pkg-config library directories of OpenSSL and
## the h3 stack when they are outside the system's own, so an OpenSSL 3.5 built
## into a custom prefix is the one std/openssl and ngtcp2 both use, with no
## LD_LIBRARY_PATH. On Linux `/usr/local/lib` counts as outside: some distros
## (Fedora) do not search it, so an h3 stack installed there needs the rpath,
## and other bare-name loads (zlib, brotli, zstd) then also prefer that prefix.
##
## `NAVI_OPENSSL_DIR` (read at compile time) names a directory that is searched
## first. `-d:naviNoOpenSSLRpath` turns all of this off, and a build that links
## OpenSSL itself (`--dynlibOverride:ssl`) does not need it.

import std/[os, strutils]

proc naviPkgConfig*(args: string): tuple[output: string, exitCode: int]
    {.compileTime.} =
  ## `pkg-config <args>` for the h3 link, with the macOS OpenSSL 3 kegs on
  ## its search path. Homebrew's openssl@3 is keg-only and MacPorts keeps
  ## openssl3 under libexec, so neither .pc file is visible to a stock
  ## pkg-config; ngtcp2 and nghttp3, which are linked, then fail to resolve
  ## their `Requires: libssl`. A directory that does not exist is ignored.
  var path = getEnv("PKG_CONFIG_PATH")
  when defined(macosx):
    var kegs: seq[string]
    let brew = getEnv("HOMEBREW_PREFIX")
    if brew.len > 0: kegs.add brew / "opt/openssl@3/lib/pkgconfig"
    for d in ["/opt/homebrew/opt/openssl@3/lib/pkgconfig",
              "/usr/local/opt/openssl@3/lib/pkgconfig",
              "/opt/local/libexec/openssl3/lib/pkgconfig"]:
      if d notin kegs: kegs.add d
    for d in kegs:
      if dirExists(d) and d notin path.split(':'):
        path = if path.len > 0: path & ":" & d else: d
  result =
    when defined(windows): gorgeEx("pkg-config " & args)
    else: gorgeEx("PKG_CONFIG_PATH=" & quoteShell(path) & " pkg-config " & args)
  result.output = result.output.strip()

const naviOpenSslRpathOn = defined(ssl) and not defined(naviNoOpenSSLRpath) and
                           not compileOption("dynlibOverride", "ssl")

when naviOpenSslRpathOn and (defined(macosx) or defined(linux)):
  const sslLeaf = when defined(macosx): "libssl.3.dylib" else: "libssl.so.3"

  proc systemLibDir(dir: string): bool {.compileTime.} =
    ## Directories the loader searches anyway, or that hold far more than
    ## OpenSSL (see the module doc): never worth an rpath.
    let d = dir.strip(leading = false, chars = {'/'})
    when defined(macosx):
      d in ["/usr/lib", "/usr/local/lib", "/opt/homebrew/lib", "/opt/local/lib"]
    else:
      d.startsWith("/lib") or d.startsWith("/usr/lib")

  proc pkgLibDir(pkg: string): string {.compileTime.} =
    let (output, code) = naviPkgConfig("--variable=libdir " & pkg)
    result = if code == 0: output else: ""
    when defined(macosx):
      # Homebrew's .pc files name the versioned keg (<prefix>/Cellar/<f>/<v>/lib),
      # which `brew upgrade` deletes; <prefix>/opt/<f> is the stable link to it.
      let i = result.find("/Cellar/")
      if i >= 0:
        let parts = result[i + "/Cellar/".len .. ^1].split('/')
        if parts.len >= 2:
          result = result[0 ..< i] & "/opt/" & parts[0] &
                   (if parts.len > 2: "/" & parts[2 .. ^1].join("/") else: "")

  proc rpathFlags(): string {.compileTime.} =
    var dirs: seq[string]
    proc keep(dirs: var seq[string]; dir: string) =
      # A quote would end the shell word the flag is passed in, and a comma
      # would split the -Wl, argument.
      let d = dir.strip()
      if d.len > 0 and d.isAbsolute and '\'' notin d and ',' notin d and
         d notin dirs and
         not systemLibDir(d):
        dirs.add d

    let explicit = getEnv("NAVI_OPENSSL_DIR")
    if explicit.len > 0:
      if not fileExists(explicit / sslLeaf):
        # A {.warning.} here would fire whether or not this branch runs.
        echo "navi: Warning: NAVI_OPENSSL_DIR=" & explicit & " has no " &
             sslLeaf & "; ignoring it"
      else:
        dirs.keep explicit
    when defined(naviHttp3):
      # libssl first: the copy ngtcp2's crypto binding links is the one
      # std/openssl must dlopen, or the process holds two OpenSSLs. (If
      # pkg-config cannot see libssl at all, the h3 link fails in quic.nim.)
      for pkg in ["libssl", "libngtcp2_crypto_ossl", "libngtcp2", "libnghttp3"]:
        dirs.keep pkgLibDir(pkg)
    when defined(macosx):
      let brew = getEnv("HOMEBREW_PREFIX")
      if brew.len > 0: dirs.keep brew / "opt/openssl@3/lib"
      when defined(arm64):
        dirs.keep "/opt/homebrew/opt/openssl@3/lib"
        dirs.keep "/usr/local/opt/openssl@3/lib"
      else:
        dirs.keep "/usr/local/opt/openssl@3/lib"
        dirs.keep "/opt/homebrew/opt/openssl@3/lib"
      dirs.keep "/opt/local/libexec/openssl3/lib"
    for d in dirs:
      result.add " -Wl,-rpath,'" & d & "'"

  const naviOpenSslRpaths* = rpathFlags()
    ## The linker flags this module adds (exported for tests and diagnostics).
  when naviOpenSslRpaths.len > 0:
    {.passL: naviOpenSslRpaths.}
else:
  const naviOpenSslRpaths* = ""
