/* macOS half of tls_conformance.sh's default-store case: a library that makes ONE
 * process read another file where it opens the default trust store. It stands in for
 * Linux's private mount namespace, which macOS has no equivalent of.
 *
 * dyld applies __interpose tuples to every image in the process, the shared cache
 * included, so this reaches the open inside either libcrypto (Homebrew's OpenSSL or
 * Apple's LibreSSL). navi still picks the path by itself: only an open of exactly
 * NAVI_TLS_STORE_FROM is redirected, to NAVI_TLS_STORE_TO. No file on the system is
 * changed and no other process is affected.
 *
 * Test-only: nothing in src/ knows about it. The loader ignores it for programs that
 * are SIP-protected, setuid or signed with the hardened runtime. */
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *redirect(const char *path) {
  const char *from = getenv("NAVI_TLS_STORE_FROM");
  const char *to = getenv("NAVI_TLS_STORE_TO");
  return path && from && to && strcmp(path, from) == 0 ? to : path;
}

static FILE *redirected_fopen(const char *path, const char *mode) {
  return fopen(redirect(path), mode);
}

static int redirected_open(const char *path, int flags, ...) {
  int mode = 0;
  if (flags & O_CREAT) {
    va_list args;
    va_start(args, flags);
    mode = va_arg(args, int);
    va_end(args);
  }
  return open(redirect(path), flags, mode);
}

__attribute__((used, section("__DATA,__interpose"))) static const struct {
  const void *replacement, *original;
} interposers[] = {
  {(const void *)redirected_fopen, (const void *)fopen},
  {(const void *)redirected_open, (const void *)open},
};
