"""The mutations behind tests/interop/tls_sabotage.sh.

  python3 -I tls_sabotage.py <copied tree> <nimcache dir> [mutation ...]

A mutation is a list of exact-match edits. Each pattern must occur exactly once in
its file, so a refactoring that moves the code breaks this script loudly instead of
leaving a mutation that changes nothing. A mutation counts as caught only when the
suite ran to the end (exit 1; a build error is exit 3) and failed for exactly the
expected cases, on exactly the expected backends.

Two controls come first, on every run: the unmutated tree must pass, and an
{.error.} added to each mutated file must break every client that uses it, which
proves that the files edited here are the files being compiled.

navi checks a name twice, bound into the handshake and in `verifyPeer` after it, and
each hides the loss of the other from a plain request. So each is also removed alone,
per backend and per connect path. Without the first, the second must be what refuses
(LATE); without the second, the `resumed` cases, where the first does nothing, must
end up accepted.
"""
import os
import re
import subprocess
import sys

BACKENDS = ("sync", "asyncdispatch", "chronos")
LIBRESSL = "libressl"   # the sync client on Apple's LibreSSL: macOS only. It has checks
                        # of its own, so only the mutations that name it look at it.
CTX = "src/navi/backend/openssl_ctx.nim"
API = "src/navi/backend/api.nim"
ASYNC = "src/navi/backend/asyncdispatch.nim"
CHRONOS = "src/navi/backend/chronos.nim"
CHRONOS_TLS = "src/navi/backend/chronos_tls.nim"

# Case names are the labels tls_conformance.nim prints. Every way of opening a
# connection refuses one certificate for its name and one for its dates.
PATHS = ("proxy", "socks5", "wss", "redirect", "two-clients", "unbounded", "unix")
IDENTITY = {"wrong-name", "wrong-ip", "wrong-ip6", "mtls-wrong-name"} | {p + "-wrong-name" for p in PATHS}
RESUMED_PATHS = ("direct", "unbounded", "proxy", "socks5", "wss", "unix")
RESUMED_IDENTITY = {"resumed-direct-wrong-ip"} | {
    "resumed-%s-wrong-name" % p for p in RESUMED_PATHS}
RESUMED_TIME = {"resumed-%s-expired" % p for p in RESUMED_PATHS}
RESUMED = RESUMED_IDENTITY | RESUMED_TIME
TIME = {"expired", "not-yet-valid", "expired-intermediate",
        "store-expired"} | {p + "-expired" for p in PATHS}
STORE_REJECT = {"store-reject", "store-env-file", "store-env-dir"}
UNTRUSTED = {"self-signed", "untrusted-root", "untrusted-root-omitted",
             "missing-intermediate", "store-untrusted-root", "store-replaced"} | STORE_REJECT
WEAK_DIGEST = {"weak-digest", "sha1-digest", "sha1-intermediate", "cross-sha1"}
CROSS_SIGNED = {"cross-sha1-both", "cross-weak-key-both"}
WEAK_KEY = {"weak-key", "weak-ca-key", "cross-weak-key"}   # checked on LibreSSL only
EVERY_DEFECT = IDENTITY | TIME | UNTRUSTED | {
    "non-ca-issuer", "client-eku", "bad-signature"} | WEAK_DIGEST
# Cases a good certificate passes only because a CA was loaded.
NEEDS_CA = {"valid", "mtls", "valid-ip6", "wrong-name-control", "wrong-ip-control",
            "untrusted-root-control", "self-signed-control", "proxy-valid",
            "socks5-valid", "wss-valid", "unbounded-valid", "unix-valid", "unix-pin-mismatch",
            "store-accept", "cross-sha1-new", "cross-weak-key-new"} | CROSS_SIGNED
# How the client must have failed the expected cases, where the case alone does not
# tell: it took the bad certificate, or it refused it only in `verifyPeer`.
TAKEN = "ACCEPTED"
LATE = "got 'navi: certificate does not match "


def on_unix(cases):
    return {c for c in cases if c.startswith(("unix-", "resumed-unix-"))}


# What a machine cannot run it says so about, and then it is not expected to fail.
SKIPPABLE = {
    "SKIP: default-store acceptance": {
        "store-accept", "store-untrusted-root", "store-expired", "store-replaced"},
    "SKIP: certificate checks for IPv6": {"valid-ip6", "wrong-ip6"},
}

# --- edits --------------------------------------------------------------------
# Declarations for the edits that reach into the finished SSL_CTX. A name that Apple's
# LibreSSL lacks would end that client, and the suite with it, before its last cases.
NEW_CONTEXT = "\n  proc newTlsContext*("
HOOKS = '''
  proc sabGetStore(ctx: SslCtx): pointer {.cdecl, dynlib: DLLSSLName, importc: "SSL_CTX_get_cert_store".}
  proc sabFlags(p: pointer, f: culong): cint {.cdecl, dynlib: DLLUtilName, importc: "X509_STORE_set_flags".}
  proc sabSetErr(c: pointer, e: cint) {.cdecl, dynlib: DLLUtilName, importc: "X509_STORE_CTX_set_error".}
  proc sabGetErr(c: pointer): cint {.cdecl, dynlib: DLLUtilName, importc: "X509_STORE_CTX_get_error".}
  proc sabStore(ctx: SslCtx, s: pointer) {.cdecl, dynlib: DLLSSLName, importc: "SSL_CTX_set_cert_store".}
  proc sabNewStore(): pointer {.cdecl, dynlib: DLLUtilName, importc: "X509_STORE_new".}
  proc sabVerify(ctx: SslCtx, m: cint, cb: pointer) {.cdecl, dynlib: DLLSSLName, importc: "SSL_CTX_set_verify".}
  proc sabTrustAll(ok: cint, c: pointer): cint {.cdecl.} =
    if ok == 0 and sabGetErr(c) in [18.cint, 19, 20, 21]:
      sabSetErr(c, 0)
      return 1
    ok
'''
CONTEXT_DONE = ("    addCtxOptions(result.context, SSL_OP_NO_RENEGOTIATION)\n"
                "    ok = true")


def on_context(statement):
    """Run `statement` on every new context, after its CAs are loaded."""
    return [(CTX, NEW_CONTEXT, HOOKS + NEW_CONTEXT),
            (CTX, CONTEXT_DONE, "    " + statement + "\n" + CONTEXT_DONE)]


def load_from_env(arguments):
    """Add a CA location named by the environment to every verifying context."""
    return [(CTX, "  import std/[net, openssl,", "  import std/[os, net, openssl,")] + on_context(
        "if cfg.wantsVerify: discard SSL_CTX_load_verify_locations(result.context, "
        + arguments + ")")


VERIFY_NONE = on_context("sabVerify(result.context, 0, nil)")
NO_BINDING = [(CTX, "    if not verify: return true\n    if needsChainCheck()",
               "    return true\n    if needsChainCheck()")]
NO_NAME_CHECK = [(CTX, "      if isIpAddress(name): checkCertIp(ssl, name)   "
                       "# match the iPAddress SAN\n      else: checkCertName(ssl, name)",
                  "      discard")]
NO_RESULT_CHECK = [(CTX, "      let code = verifyResult(ssl)\n"
                         "      if code != X509_V_OK:\n        fail(",
                    "      let code = verifyResult(ssl)\n"
                    "      if false:\n        fail(")]
VERIFY_MODE = "verifyMode = if cfg.wantsVerify: CVerifyPeer else: CVerifyNone,"

# The two checks of one backend, one edit per place that makes them. asyncdispatch and
# chronos have two connect paths each, a Unix socket's and TCP's, but chronos creates
# the SSL of both in one place.
BIND_SYNC = [(CTX, "    result = newClientSsl(ctx, fd, host, verify, slot)",
              "    result = newClientSsl(ctx, fd, host, false, slot)")]
RECHECK_SYNC = [(CTX, "    verifyPeer(result, host, verify, slot)", "    discard")]


def bind_async(fd):
    ssl = "newClientSsl(conn.ctx, " + fd + ".SocketHandle, host,\n" + " " * 36
    return [(ASYNC, ssl + "cfg.wantsVerify", ssl + "false")]


def recheck_async(hop, fd, comment):
    handshake = ("driveHandshake(conn.ssl, " + hop + ", " + fd + ", host, cfg.wantsVerify,\n" +
                 " " * 33 + "conn.slot, conn.state)\n" + comment)
    return [(ASYNC, handshake + " " * 12 +
             "verifyPeer(conn.ssl, host, cfg.wantsVerify, conn.slot)",
             handshake + " " * 12 + "discard")]


def recheck_chronos(indent):
    line = "\n" + " " * indent
    return [(CHRONOS, line + "verifyPeer(tlsc.sslPtr, host, cfg.wantsVerify, slot)",
             line + "discard")]


BIND_ASYNC_UNIX, BIND_ASYNC_TCP = bind_async("conn.fd"), bind_async("fd")
RECHECK_ASYNC_UNIX = recheck_async("nil", "conn.fd", "")
RECHECK_ASYNC_TCP = recheck_async("conn.hop", "fd", " " * 12 + "# The slot makes a rejection evict "
                                  "this peer's cached session (#440).\n")
SLOT_ASYNC_UNIX = ('conn.slot = resumeSlot(cfg, host & ":" & $port)\n' + " " * 12 +
                   "conn.ssl = newClientSsl(conn.ctx, conn.fd.SocketHandle")
BIND_CHRONOS = [(CHRONOS_TLS, "newClientSslMem(ctx, host, verify, slot)",
                 "newClientSslMem(ctx, host, false, slot)")]
RECHECK_CHRONOS_UNIX, RECHECK_CHRONOS_TCP = recheck_chronos(12), recheck_chronos(14)

# name: (edits, failing cases, backends, how the client failed them: TAKEN, LATE, or
#        None when that differs from case to case)
MUTATIONS = {
    "verification-always-off": (
        [(API, "proc wantsVerify*(tls: TlsConfig): bool = not tls.insecureSkipVerify",
          "proc wantsVerify*(tls: TlsConfig): bool = false")],
        EVERY_DEFECT | RESUMED, BACKENDS, TAKEN),
    "no-identity-check": (
        NO_BINDING + NO_NAME_CHECK, IDENTITY | RESUMED_IDENTITY, BACKENDS, TAKEN),
    "no-time-check": (
        on_context("discard sabFlags(sabGetStore(result.context), 0x200000)"),
        TIME | RESUMED_TIME, BACKENDS, TAKEN),
    "untrusted-roots-accepted": (
        on_context("if cfg.wantsVerify: "
                   "sabVerify(result.context, 1, cast[pointer](sabTrustAll))"),
        UNTRUSTED, BACKENDS, TAKEN),
    "no-chain-check-at-either-layer": (
        VERIFY_NONE + NO_RESULT_CHECK, EVERY_DEFECT | RESUMED_TIME, BACKENDS, None),
    "no-identity-check-sync": (
        BIND_SYNC + RECHECK_SYNC, IDENTITY | RESUMED, ("sync",), TAKEN),
    "no-identity-check-asyncdispatch": (
        BIND_ASYNC_TCP + BIND_ASYNC_UNIX + RECHECK_ASYNC_TCP + RECHECK_ASYNC_UNIX,
        IDENTITY | RESUMED, ("asyncdispatch",), TAKEN),
    "no-identity-check-chronos": (
        BIND_CHRONOS + RECHECK_CHRONOS_TCP + RECHECK_CHRONOS_UNIX,
        IDENTITY | RESUMED, ("chronos",), TAKEN),
    # Only the binding gone: `verifyPeer` must still refuse, on every path.
    "identity-not-bound-in-handshake": (NO_BINDING, IDENTITY, BACKENDS, LATE),
    "identity-not-bound-sync": (BIND_SYNC, IDENTITY, ("sync",), LATE),
    "identity-not-bound-asyncdispatch-tcp": (
        BIND_ASYNC_TCP, IDENTITY - on_unix(IDENTITY), ("asyncdispatch",), LATE),
    "identity-not-bound-asyncdispatch-unix": (
        BIND_ASYNC_UNIX, on_unix(IDENTITY), ("asyncdispatch",), LATE),
    "identity-not-bound-chronos": (BIND_CHRONOS, IDENTITY, ("chronos",), LATE),
    # Only `verifyPeer` gone, or half of what it checks.
    "no-verify-peer-sync": (RECHECK_SYNC, RESUMED, ("sync",), TAKEN),
    "no-verify-peer-asyncdispatch-tcp": (
        RECHECK_ASYNC_TCP, RESUMED - on_unix(RESUMED), ("asyncdispatch",), TAKEN),
    "no-verify-peer-asyncdispatch-unix": (
        RECHECK_ASYNC_UNIX, on_unix(RESUMED), ("asyncdispatch",), TAKEN),
    "no-verify-peer-chronos-tcp": (
        RECHECK_CHRONOS_TCP, RESUMED - on_unix(RESUMED), ("chronos",), TAKEN),
    "no-verify-peer-chronos-unix": (
        RECHECK_CHRONOS_UNIX, on_unix(RESUMED), ("chronos",), TAKEN),
    "verify-peer-ignores-the-name": (NO_NAME_CHECK, RESUMED_IDENTITY, BACKENDS, TAKEN),
    "verify-peer-ignores-the-chain": (NO_RESULT_CHECK, RESUMED_TIME, BACKENDS, TAKEN),
    # The SPKI pins are checked in the handshake, through the slot, and after it.
    "no-pin-check": (
        [(CTX, "      if pin.len == 0 or pin notin c.pins:\n", "      if false:\n")],
        {"unix-pin-mismatch"}, BACKENDS, TAKEN),
    "no-pin-check-asyncdispatch-unix": (
        [(ASYNC, "            postHandshakeVerify(conn.ssl, host, cfg, conn.slot)\n",
          "            discard\n"),
         (ASYNC, SLOT_ASYNC_UNIX, SLOT_ASYNC_UNIX.replace(
             'resumeSlot(cfg, host & ":" & $port)', "proxyResumeSlot(cfg, host, port)"))],
        {"unix-pin-mismatch"}, ("asyncdispatch",), TAKEN),
    "no-pin-check-chronos-unix": (
        [(CHRONOS, "\n            postHandshakeVerify(tlsc.sslPtr, host, cfg, slot)\n",
          "\n            discard\n"),
         (CHRONOS, '\n            let slot = resumeSlot(cfg, host & ":" & $port)\n',
          "\n            let slot = proxyResumeSlot(cfg, host, port)\n")],
        {"unix-pin-mismatch"}, ("chronos",), TAKEN),
    "no-identity-check-in-the-blocking-handshake": (
        # The sync client without timeouts; `wait` is what drives a bounded handshake.
        [(CTX, old, old.replace("verify,", "verify and not wait.isNil,"))
         for _, old, _ in BIND_SYNC + RECHECK_SYNC],
        {"unbounded-wrong-name", "resumed-unbounded-wrong-name",
         "resumed-unbounded-expired"}, ("sync",), TAKEN),
    "no-identity-check-for-ipv6": (
        [(CTX, "    if isIp:\n      let param",
          "    if ':' in host: return true\n"
          "    if isIp:\n      let param"),
         (CTX, NO_NAME_CHECK[0][1], "      if ':' in host: discard\n      el" +
          NO_NAME_CHECK[0][1].lstrip())],
        {"wrong-ip6"}, BACKENDS, TAKEN),
    # The next two still refuse every bad certificate, but after the handshake, or
    # for want of any CA. Only the exact error and the server's record show it.
    "context-verify-none": (
        [(CTX, VERIFY_MODE, "verifyMode = CVerifyNone,")],
        EVERY_DEFECT | NEEDS_CA, BACKENDS, None),
    "verify-none-after-ca-load": (VERIFY_NONE, EVERY_DEFECT, BACKENDS, None),
    "default-store-not-loaded": (
        on_context("if cfg.wantsVerify and cfg.caFile.len + cfg.caBundle.len == 0: "
                   "sabStore(result.context, sabNewStore())"),
        {"store-accept", "store-expired"}, BACKENDS, None),
    "environment-replaces-the-store": (
        [(CTX, VERIFY_MODE, "verifyMode = if cfg.wantsVerify: "
                            "CVerifyPeerUseEnvVars else: CVerifyNone,")],
        {"store-env-file", "store-env-dir"}, BACKENDS, TAKEN),
    "ssl-cert-file-honoured": (
        load_from_env('getEnv("SSL_CERT_FILE").cstring, nil'),
        {"store-env-file"}, BACKENDS, TAKEN),
    "ssl-cert-dir-honoured": (
        load_from_env('nil, getEnv("SSL_CERT_DIR").cstring'),
        {"store-env-dir"}, BACKENDS, TAKEN),
    "no-sni": (
        [(CTX, "discard SSL_set_tlsext_host_name(ssl, name.cstring)", "discard")],
        {"sni"}, BACKENDS, None),
    # What navi checks itself where the library does not (`installChainCheck`).
    "libressl-no-check-of-its-own": (
        [(CTX, "    installChainCheck(result.context, cfg.wantsVerify)\n", "")],
        IDENTITY | WEAK_DIGEST | WEAK_KEY, (LIBRESSL,), None),
    "libressl-weak-signatures-accepted": (
        [(CTX, "      if i < n - 1 and not strongSignature(certDer(cert)):",
          "      if false:")], WEAK_DIGEST, (LIBRESSL,), TAKEN),
    "libressl-weak-keys-accepted": (
        [(CTX, "      if not strong:\n", "      if false:\n")],
        WEAK_KEY, (LIBRESSL,), TAKEN),
    "libressl-only-the-leaf-is-checked": (
        [(CTX, "    for i in 0 ..< n:\n      let cert = chainCheck",
          "    for i in 0 ..< 1:\n      let cert = chainCheck")],
        {"sha1-intermediate", "weak-ca-key", "cross-sha1", "cross-weak-key"}, (LIBRESSL,),
        TAKEN),
    "libressl-the-chain-the-server-sent-first": (
        [(CTX, "const X509_V_FLAG_TRUSTED_FIRST = 0x8000.culong",
          "const X509_V_FLAG_TRUSTED_FIRST = 0.culong")],
        CROSS_SIGNED, (LIBRESSL,), None),
}


class Fatal(Exception):
    pass


def apply(tree, edits):
    """Apply `edits`, returning the originals to put back."""
    originals = {}
    for name, old, new in edits:
        path = os.path.join(tree, name)
        with open(path, encoding="utf-8") as source:
            text = source.read()
        originals.setdefault(path, text)
        if text.count(old) != 1:
            restore(originals)
            raise Fatal("pattern occurs %d times, not once, in %s:\n%s"
                        % (text.count(old), name, old))
        with open(path, "w", encoding="utf-8") as sink:
            sink.write(text.replace(old, new))
    return originals


def restore(originals):
    for path, text in originals.items():
        with open(path, "w", encoding="utf-8") as sink:
            sink.write(text)


def run_suite(tree, cache):
    env = dict(os.environ, NAVI_TLS_NIMCACHE=cache)
    done = subprocess.run(
        ["bash", os.path.join(tree, "tests/interop/tls_conformance.sh")],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT)
    return done.returncode, done.stdout.decode("utf-8", "replace")


def judge(status, out, expected, backends, how):
    """What is wrong with this run, as a list; empty when the sabotage was caught."""
    if status != 1:
        return ["the suite exited with %d, not 1" % status]
    if LIBRESSL in backends and "on Apple's LibreSSL" not in out:
        return ["the suite did not run on LibreSSL"]
    looked_at = [b for b in BACKENDS + (LIBRESSL,) if b != LIBRESSL or b in backends]
    failures = {b: {} for b in BACKENDS + (LIBRESSL,)}
    for backend, case, detail in re.findall(r"(?m)^FAIL \[(\w+)\] ([\w-]+): (.*)$", out):
        failures[backend].setdefault(case, []).append(detail)
    for notice, cases in SKIPPABLE.items():
        if notice in out:
            expected = expected - cases
    problems = []
    for backend in looked_at:
        got = failures[backend]
        want = expected if backend in backends else set()
        for case in sorted(want - set(got)):
            problems.append("%s: %s did not fail" % (backend, case))
        for case in sorted(set(got) - want):
            problems.append("%s: %s failed too: %s" % (backend, case, got[case][0]))
        for case in sorted(want & set(got)) if how else ():
            if not any(how in d for d in got[case]):
                problems.append("%s: %s failed, but not with %r: %s"
                                % (backend, case, how, got[case][0]))
    return problems


def check_canary(tree, cache):
    """The files edited here must be the ones compiled, on every backend."""
    for name, users in ((CTX, 3), (API, 3), (ASYNC, 1), (CHRONOS, 1),
                        (CHRONOS_TLS, 1)):
        marker = "sabotage canary in " + os.path.basename(name)
        path = os.path.join(tree, name)
        with open(path, encoding="utf-8") as source:
            original = source.read()
        try:
            with open(path, "a", encoding="utf-8") as sink:
                sink.write('\n{.error: "%s".}\n' % marker)
            status, out = run_suite(tree, cache)
        finally:
            restore({path: original})
        hits = out.count("Error: " + marker)
        if status != 3 or hits != users:
            raise Fatal("an {.error.} in %s must break %d of the clients, but broke %d "
                        "(exit %d): the mutated source is not what gets compiled\n%s"
                        % (name, users, hits, status, out[-3000:]))


def main():
    tree, cache, chosen = sys.argv[1], sys.argv[2], sys.argv[3:] or list(MUTATIONS)
    unknown = [name for name in chosen if name not in MUTATIONS]
    if unknown:
        raise Fatal("no such mutation: %s (have: %s)"
                    % (" ".join(unknown), " ".join(MUTATIONS)))

    for name in chosen:   # a pattern that no longer fits is better found now than halfway
        restore(apply(tree, MUTATIONS[name][0]))
    if sys.platform != "darwin":
        skipped = [name for name in chosen if LIBRESSL in MUTATIONS[name][2]]
        chosen = [name for name in chosen if name not in skipped]
        if skipped:
            print("SKIP: needs Apple's LibreSSL: " + " ".join(skipped), flush=True)

    status, out = run_suite(tree, cache)
    if status != 0:
        raise Fatal("the unmutated baseline must pass, but exited %d:\n%s" % (status, out))
    print("baseline: passes unmutated", flush=True)
    for line in out.splitlines():
        if line.startswith("SKIP: "):
            print("  " + line, flush=True)
    check_canary(tree, cache)
    print("canary: the mutated files are the ones compiled", flush=True)

    survived = 0
    for name in chosen:
        edits, expected, backends, how = MUTATIONS[name]
        originals = apply(tree, edits)
        try:
            status, out = run_suite(tree, cache)
        finally:
            restore(originals)
        problems = judge(status, out, expected, backends, how)
        if problems:
            survived += 1
            print("NOT CAUGHT  %s\n  %s\n--- suite output (tail)\n%s"
                  % (name, "\n  ".join(problems), out[-3000:]), flush=True)
        else:
            print("caught      %s (%s)" % (name, ", ".join(backends)), flush=True)
    if survived:
        raise Fatal("%d of %d mutations were not caught as expected"
                    % (survived, len(chosen)))
    print("tls_sabotage: all %d mutations caught" % len(chosen))


if __name__ == "__main__":
    try:
        main()
    except Fatal as err:
        print("tls_sabotage:", err, file=sys.stderr)
        sys.exit(1)
