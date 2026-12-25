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

Not here, because no request can show it on a current OpenSSL: removing only the
post-handshake `verifyPeer` checks, which the in-handshake ones mask. The unit tests
drive `verifyPeer` on its own.
"""
import os
import re
import subprocess
import sys

BACKENDS = ("sync", "asyncdispatch", "chronos")
CTX = "src/navi/backend/openssl_ctx.nim"
API = "src/navi/backend/api.nim"
ASYNC = "src/navi/backend/asyncdispatch.nim"
CHRONOS = "src/navi/backend/chronos.nim"
CHRONOS_TLS = "src/navi/backend/chronos_tls.nim"

# Case names are the labels tls_conformance.nim prints. Every way of opening a
# connection refuses one certificate for its name and one for its dates.
PATHS = ("proxy", "socks5", "wss", "redirect", "two-clients", "unbounded", "unix")
IDENTITY = {"wrong-name", "wrong-ip", "wrong-ip6"} | {p + "-wrong-name" for p in PATHS}
TIME = {"expired", "not-yet-valid", "expired-intermediate",
        "store-expired"} | {p + "-expired" for p in PATHS}
STORE_REJECT = {"store-reject", "store-env-file", "store-env-dir"}
UNTRUSTED = {"self-signed", "untrusted-root", "untrusted-root-omitted",
             "missing-intermediate", "store-untrusted-root", "store-replaced"} | STORE_REJECT
EVERY_DEFECT = IDENTITY | TIME | UNTRUSTED | {
    "non-ca-issuer", "client-eku", "bad-signature", "weak-digest"}
# Cases a good certificate passes only because a CA was loaded.
NEEDS_CA = {"valid", "valid-ip6", "wrong-name-control", "wrong-ip-control",
            "untrusted-root-control", "self-signed-control", "proxy-valid",
            "socks5-valid", "wss-valid", "unbounded-valid", "unix-valid", "store-accept"}
# What a machine cannot run it says so about, and then it is not expected to fail.
SKIPPABLE = {
    "SKIP: default-store acceptance": {
        "store-accept", "store-untrusted-root", "store-expired", "store-replaced"},
    "SKIP: certificate checks for IPv6": {"valid-ip6", "wrong-ip6"},
}

# --- edits --------------------------------------------------------------------
# Declarations for the edits that reach into the finished SSL_CTX.
NEW_CONTEXT = "\n  proc newTlsContext*("
HOOKS = '''
  proc sabParam(ctx: SslCtx): pointer {.cdecl, dynlib: DLLSSLName, importc: "SSL_CTX_get0_param".}
  proc sabFlags(p: pointer, f: culong): cint {.cdecl, dynlib: DLLUtilName, importc: "X509_VERIFY_PARAM_set_flags".}
  proc sabSetErr(c: pointer, e: cint) {.cdecl, dynlib: DLLUtilName, importc: "X509_STORE_CTX_set_error".}
  proc sabGetErr(c: pointer): cint {.cdecl, dynlib: DLLUtilName, importc: "X509_STORE_CTX_get_error".}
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
NO_BINDING = [(CTX, "    if not verify: return true\n    resolveIdentityApi()",
               "    return true\n    resolveIdentityApi()")]
NO_NAME_CHECK = [(CTX, "      if isIpAddress(host): checkCertIp(ssl, host)   "
                       "# match the iPAddress SAN\n      else: checkCertName(ssl, host)",
                  "      discard")]
NO_RESULT_CHECK = [(CTX, "      let code = verifyResult(ssl)\n"
                         "      if code != X509_V_OK:\n        fail(",
                    "      let code = verifyResult(ssl)\n"
                    "      if false:\n        fail(")]
VERIFY_MODE = "verifyMode = if cfg.wantsVerify: CVerifyPeer else: CVerifyNone,"

# One backend without its identity checks. asyncdispatch and chronos have two
# connect paths each, a Unix socket's and TCP's.
SYNC_IDENTITY = [
    (CTX, "    result = newClientSsl(ctx, fd, host, verify, slot)",
     "    result = newClientSsl(ctx, fd, host, false, slot)"),
    (CTX, "    verifyPeer(result, host, verify, slot)", "    discard")]


def async_identity(fd, comment):
    ssl = "newClientSsl(conn.ctx, " + fd + ".SocketHandle, host,\n" + " " * 36
    handshake = "driveHandshake(conn.ssl, " + fd + ", host, cfg.wantsVerify)\n" + comment
    return [
        (ASYNC, ssl + "cfg.wantsVerify", ssl + "false"),
        (ASYNC, handshake + " " * 12 + "verifyPeer(conn.ssl, host, cfg.wantsVerify, conn.slot)",
         handshake + " " * 12 + "discard")]


def chronos_identity(indent):
    line = "\n" + " " * indent
    return (CHRONOS, line + "verifyPeer(tlsc.sslPtr, host, cfg.wantsVerify, slot)",
            line + "discard")


# name: (edits, failing cases, backends, whether the bad certificates end up
#        ACCEPTED rather than refused too late or for another reason)
MUTATIONS = {
    "verification-always-off": (
        [(API, "proc wantsVerify*(tls: TlsConfig): bool = not tls.insecureSkipVerify",
          "proc wantsVerify*(tls: TlsConfig): bool = false")],
        EVERY_DEFECT, BACKENDS, True),
    "no-identity-check": (
        NO_BINDING + NO_NAME_CHECK, IDENTITY, BACKENDS, True),
    "no-time-check": (
        on_context("discard sabFlags(sabParam(result.context), 0x200000)"),
        TIME, BACKENDS, True),
    "untrusted-roots-accepted": (
        on_context("if cfg.wantsVerify: "
                   "sabVerify(result.context, 1, cast[pointer](sabTrustAll))"),
        UNTRUSTED, BACKENDS, True),
    "no-chain-check-at-either-layer": (
        VERIFY_NONE + NO_RESULT_CHECK, EVERY_DEFECT, BACKENDS, False),
    "no-identity-check-sync": (SYNC_IDENTITY, IDENTITY, ("sync",), True),
    "no-identity-check-asyncdispatch": (
        async_identity("conn.fd", "") +
        async_identity("fd", " " * 12 + "# The slot makes a rejection evict this "
                             "peer's cached session (#440).\n"),
        IDENTITY, ("asyncdispatch",), True),
    "no-identity-check-chronos": (
        [(CHRONOS_TLS, "newClientSslMem(ctx, host, verify, slot)",
          "newClientSslMem(ctx, host, false, slot)"),
         chronos_identity(12), chronos_identity(14)],
        IDENTITY, ("chronos",), True),
    "no-identity-check-in-the-blocking-handshake": (
        # The sync client without timeouts; `wait` is what drives a bounded handshake.
        [(CTX, old, old.replace("verify,", "verify and not wait.isNil,"))
         for _, old, _ in SYNC_IDENTITY],
        {"unbounded-wrong-name"}, ("sync",), True),
    "no-identity-check-for-ipv6": (
        [(CTX, "    if isIpAddress(host):\n      if paramSet1IpAsc",
          "    if ':' in host: return true\n"
          "    if isIpAddress(host):\n      if paramSet1IpAsc"),
         (CTX, NO_NAME_CHECK[0][1], "      if ':' in host: discard\n      el" +
          NO_NAME_CHECK[0][1].lstrip())],
        {"wrong-ip6"}, BACKENDS, True),
    # The next three still refuse every bad certificate, but after the handshake, or
    # for want of any CA. Only the exact error and the server's record show it.
    "context-verify-none": (
        [(CTX, VERIFY_MODE, "verifyMode = CVerifyNone,")],
        EVERY_DEFECT | NEEDS_CA, BACKENDS, False),
    "verify-none-after-ca-load": (VERIFY_NONE, EVERY_DEFECT, BACKENDS, False),
    "identity-not-bound-in-handshake": (NO_BINDING, IDENTITY, BACKENDS, False),
    "environment-replaces-the-store": (
        [(CTX, VERIFY_MODE, "verifyMode = if cfg.wantsVerify: "
                            "CVerifyPeerUseEnvVars else: CVerifyNone,")],
        {"store-env-file", "store-env-dir"}, BACKENDS, True),
    "ssl-cert-file-honoured": (
        load_from_env('getEnv("SSL_CERT_FILE").cstring, nil'),
        {"store-env-file"}, BACKENDS, True),
    "ssl-cert-dir-honoured": (
        load_from_env('nil, getEnv("SSL_CERT_DIR").cstring'),
        {"store-env-dir"}, BACKENDS, True),
    "no-sni": (
        [(CTX, "discard SSL_set_tlsext_host_name(result, host.cstring)", "discard"),
         (CTX, "discard SSL_set_tlsext_host_name(ssl, host.cstring)", "discard")],
        {"sni"}, BACKENDS, False),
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


def judge(status, out, expected, backends, accepted):
    """What is wrong with this run, as a list; empty when the sabotage was caught."""
    if status != 1:
        return ["the suite exited with %d, not 1" % status]
    failures = {b: {} for b in BACKENDS}
    for backend, case, detail in re.findall(r"(?m)^FAIL \[(\w+)\] ([\w-]+): (.*)$", out):
        failures[backend].setdefault(case, []).append(detail)
    for notice, cases in SKIPPABLE.items():
        if notice in out:
            expected = expected - cases
    problems = []
    for backend in BACKENDS:
        got = failures[backend]
        want = expected if backend in backends else set()
        for case in sorted(want - set(got)):
            problems.append("%s: %s did not fail" % (backend, case))
        for case in sorted(set(got) - want):
            problems.append("%s: %s failed too: %s" % (backend, case, got[case][0]))
        for case in sorted(want & set(got)) if accepted else ():
            if not any(d.startswith("ACCEPTED") for d in got[case]):
                problems.append("%s: %s failed, but its certificate was not accepted: %s"
                                % (backend, case, got[case][0]))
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
        edits, expected, backends, accepted = MUTATIONS[name]
        originals = apply(tree, edits)
        try:
            status, out = run_suite(tree, cache)
        finally:
            restore(originals)
        problems = judge(status, out, expected, backends, accepted)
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
