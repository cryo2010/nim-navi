#!/usr/bin/env bash
# Proves that verify.sh can fail: breaks the h3 leg's certificate verification in ten
# ways, one at a time, and requires verify.sh to fail in exactly the cases that depend
# on what was broken, on all three backends. Runs in the toolchain image:
#   docker run --rm --entrypoint bash navi-h3 tests/interop/http3/verify_sabotage.sh
#
# Each mutant is a copy of the whole tree, not of src/ alone: the repository's nim.cfg
# puts the src/ beside it ahead of any --path, so a mutated src/ elsewhere would never
# be compiled. An edit whose text is not found exactly once is an error, and so is a run
# that did not get through every check, which is what a mutant that does not compile
# looks like.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
exec python3 -I - "$ROOT" <<'PY'
import collections
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(sys.argv[1])
BACKENDS = ("sync", "asyncdispatch", "chronos")
CPP = "src/navi/backend/h3client.cpp"
API = "src/navi/backend/api.nim"


def refused(what, code):
    return "%s: refused with X509 code %d, nothing sent" % (what, code)


# The names verify_test.nim gives its checks.
TIME = [refused("expired", 10), refused("notyetvalid", 9),
        "Alt-Svc to an expired h3 origin: the POST falls back to h2, nothing sent on h3"]
NAME = [refused("wrongname", 62)]
IP6 = [refused("wrongip6", 64)]
IP = [refused("wrongip", 64)] + IP6
NONCA = [refused("noncaissuer", 79)]
REPLACES = [refused("SSL_CERT_FILE=root.pem caFile=otherroot.pem", 20)]
UNTRUSTED = [refused("nointer", 20), refused("untrusted", 19), refused("selfsigned", 18),
             refused("SSL_CERT_FILE=otherroot.pem caFile=(unset)", 20),
             refused("SSL_CERT_FILE=(unset) caFile=(unset)", 20)] + REPLACES
ALL = TIME + NAME + IP + NONCA + UNTRUSTED

RESULT = "    long vr = SSL_get_verify_result(c->ssl);   // chain + hostname (SSL_set1_host)\n"
NO_VERIFY = "  SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);\n"
CA_FILE = "    if (is_set(t->ca_file)) {\n"
BIND_IP = "        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl),\n"
WANTS = "proc wantsVerify*(tls: TlsConfig): bool = "

# (what is broken, file, text, replacement, the checks that must fail)
MUTANTS = [
    ("TlsConfig never asks for verification", API,
     WANTS + "not tls.insecureSkipVerify", WANTS + "false", ALL),
    ("the connection forgets it wants verification", CPP,
     "c->want_verify = verify != 0;", "c->want_verify = false;", ALL),
    ("the verify result is read and ignored", CPP,
     "    if (vr != X509_V_OK) {", "    if (false && vr != X509_V_OK) {", ALL),
    ("no expected hostname", CPP,
     "if (SSL_set1_host(c->ssl, sni) != 1) {", "if (false) {", NAME),
    ("no expected IP address", CPP,
     BIND_IP, BIND_IP.replace("if (", "if (false && "), IP),
    ("no expected address for an IPv6 literal", CPP,
     BIND_IP, BIND_IP.replace("if (", "if (ip_host.find(':') == std::string::npos && "),
     IP6),
    ("no validity period check", CPP, NO_VERIFY,
     NO_VERIFY + "  X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(ctx.get()), "
     "X509_V_FLAG_NO_CHECK_TIME);\n", TIME),
    ("untrusted chains forgiven", CPP, RESULT,
     RESULT + "    if (vr == 18 || vr == 19 || vr == 20) vr = X509_V_OK;\n", UNTRUSTED),
    ("non-CA issuers forgiven", CPP, RESULT,
     RESULT + "    if (vr == 79) vr = X509_V_OK;\n", NONCA),
    ("caFile adds to the default store", CPP, CA_FILE,
     CA_FILE + "      SSL_CTX_set_default_verify_paths(ctx.get());\n", REPLACES),
]


def run_suite(edit=None):
    """Run verify.sh from a fresh, optionally edited copy of the tree. Returns its exit
    code, how many checks passed, a Counter of (check, backend) failures, the output."""
    with tempfile.TemporaryDirectory(prefix="navi-h3-sabotage-") as tmp:
        tree = pathlib.Path(tmp, "navi")
        shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns(".git", "nimcache"))
        if edit is not None:
            name, old, new = edit
            source = (tree / name).read_text()
            if source.count(old) != 1:
                sys.exit("h3 sabotage: expected exactly one match in %s, found %d, for:\n%s"
                         % (name, source.count(old), old))
            (tree / name).write_text(source.replace(old, new))
        r = subprocess.run(["bash", str(tree / "tests/interop/http3/verify.sh")],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, errors="replace")
    failed = collections.Counter(
        re.findall(r"^FAIL: (.*?) \((%s)\): " % "|".join(BACKENDS), r.stdout, re.M))
    return r.returncode, len(re.findall(r"^ok: ", r.stdout, re.M)), failed, r.stdout


start = time.monotonic()
code, total, failed, out = run_suite()
if code != 0 or failed or not re.search(r"^NAVI HTTP/3 VERIFY OK ", out, re.M):
    sys.exit("%s\nh3 sabotage: the unmodified tree does not pass verify.sh" % out)
print("baseline: %d checks pass" % total, flush=True)

survived = 0
for what, name, old, new, checks in MUTANTS:
    code, passed, failed, out = run_suite((name, old, new))
    expected = collections.Counter((c, b) for c in checks for b in BACKENDS)
    if code != 0 and failed == expected and passed + failed.total() == total:
        print("caught: %s (%d checks failed)" % (what, failed.total()), flush=True)
        continue
    survived += 1
    print(out)
    print("NOT CAUGHT: %s: exit %d, %d passed, %d failed, of %d" % (
        what, code, passed, failed.total(), total))
    for check, backend in sorted((expected - failed).elements()):
        print("  should have failed: %s (%s)" % (check, backend))
    for check, backend in sorted((failed - expected).elements()):
        print("  should have passed: %s (%s)" % (check, backend), flush=True)

if survived:
    sys.exit("h3 sabotage: %d of %d mutants not caught as expected" % (survived, len(MUTANTS)))
print("NAVI HTTP/3 VERIFY SABOTAGE OK (%d mutants, %ds)" % (len(MUTANTS), time.monotonic() - start))
PY
