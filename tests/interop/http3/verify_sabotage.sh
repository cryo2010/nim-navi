#!/usr/bin/env bash
# Proves that verify.sh can fail: breaks the h3 leg's certificate verification, the alert
# it sends and its use of a host's other addresses, one way at a time, and requires
# verify.sh to fail in exactly the cases that depend on what was broken, on every backend
# that has it. Runs in the toolchain image:
#   docker run --rm --entrypoint bash navi-h3 tests/interop/http3/verify_sabotage.sh
# With an argument, only the mutants whose description contains it.
#
# Each mutant is a copy of the whole tree, not of src/ alone: the repository's nim.cfg
# puts the src/ beside it ahead of any --path, so a mutated src/ elsewhere would never
# be compiled. An edit whose text is not found exactly once is an error, and so is a run
# that did not get through every check, which is what a mutant that does not compile
# looks like.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
exec python3 -I - "$ROOT" "$@" <<'PY'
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
QUIC = "src/navi/backend/quic.nim"
ASYNC = "src/navi/backend/quic_async.nim"
CHRONOS = "src/navi/backend/quic_chronos.nim"


def refused(what, code):
    return "%s: refused with X509 code %d, nothing sent" % (what, code)


# The names verify_test.nim gives its checks.
KEPT = ["expired certificate, then a silent address: the rejection is reported",
        "expired certificate, then a refusing address: the rejection is reported"]
LATE = ["a silent address, then an expired certificate: the rejection is reported",
        "a refusing address, then an expired certificate: the rejection is reported"]
SKIPPED = "expired certificate, then a good one: served, nothing sent to the first"
CHOOSES = "the verify callback sees each address's certificate and chooses"
PIN_KEPT = "wrong SPKI pin, then a silent address: the pin failure is reported"
OWN = ["wrong SPKI pin: refused, nothing sent",
       "verify callback says no: refused, nothing sent"]
IN_HANDSHAKE = ["%s: refused in the handshake, nothing sent, insecureSkipVerify=%s" % (c, skip)
                for c in ("nocert", "badsig") for skip in ("false", "true")]
ONE_SILENT = "Alt-Svc to a host with a silent address: the POST goes over h3"
SILENT_FIRST = [ONE_SILENT,
                "silent address, then a good one: served by the good one",
                "silent IPv4 address, then a good IPv6 one: served by the good one",
                "two silent addresses and a refusing one, then a good one: served"]
REFUSING_FIRST = ["refusing address, then a good one: served by the good one"]
FDS = "no attempt left a descriptor behind"
VIA_ALT_SVC = ["Alt-Svc to a valid h3 origin: the POST goes over h3", ONE_SILENT]
EXPIRED = [refused("expired", 10),
           "Alt-Svc to an expired h3 origin: the POST falls back to h2, nothing sent on h3",
           SKIPPED] + KEPT + LATE
NOT_YET = [refused("notyetvalid", 9)]
TIME = EXPIRED + NOT_YET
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

ALERT = "      c->close_tls_alert = verify_alert(vr);\n"
STARTED = "  if not d.canStart or (inFlight > 0 and d.staggerMs > 0): return \"\"\n"
LOSERS = "    for a in live: await a.abandon()\n"

# (what is broken, file, text, replacement, the checks that must fail: on every backend,
# or per backend)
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
    ("no alert for a rejected certificate", CPP, ALERT, "", ALL),
    ("a certificate that is not valid yet gets another alert", CPP,
     "    case X509_V_ERR_CERT_NOT_YET_VALID:\n", "", NOT_YET),
    ("no alert for a refused pin or callback", QUIC,
     "    navi_h3_reject_cert(handle)\n", "", OWN + [CHOOSES, PIN_KEPT]),
    ("no alert for what OpenSSL refused", CPP,
     "      c->close_tls_alert = alert;\n", "      (void)alert;\n", IN_HANDSHAKE),
    ("only the first address is tried", QUIC,
     "  d.next < d.ips.len and (d.next == 0 or not d.expired)", "  d.next == 0 and d.ips.len > 0",
     SILENT_FIRST + REFUSING_FIRST + LATE + [SKIPPED, CHOOSES]),
    ("the next address waits for the one before it to fail", QUIC,
     STARTED, STARTED.replace(" and d.staggerMs > 0", ""),
     SILENT_FIRST + LATE[:1]),
    ("the last failure is reported, whatever came before", QUIC,
     "  d.failure.keepFailure(e)\n", "  d.failure = e\n",
     KEPT + LATE[:1] + [PIN_KEPT]),
    ("a rejected certificate is not marked as one", QUIC,
     "    if code == naviH3ErrTlsVerify: e.markCertRejection()\n", "",
     KEPT + LATE[:1]),
    ("a rejected pin is not marked as one", QUIC,
     "    e.markCertRejection()\n    raise\n", "    raise\n", [PIN_KEPT]),
    # The sync client is told by its next send() too, so it stays prompt without this.
    ("a refusing address is waited for", CPP,
     "  if (c->handshake_done || !unreachable(err)) return 0;", "  if (err) return 0;",
     dict.fromkeys(BACKENDS[1:], ["two refusing addresses: an error, at once"])),
    ("requests name the alternative, not the origin", QUIC,
     "    if authority.len > 0: authority\n", "    if false: authority\n", VIA_ALT_SVC),
    ("the attempts that lost are left open", QUIC,
     "  finally:\n    for h in live: navi_h3_close(h)\n", "  finally: discard\n",
     {"sync": [FDS]}),
    ("the attempts that lost are left open", ASYNC, LOSERS, "    discard\n",
     {"asyncdispatch": [FDS]}),
    ("the attempts that lost are left open", CHRONOS, LOSERS, "    discard\n",
     {"chronos": ["cancelled while trying the second address: everything is released",
                  FDS]}),
]

if len(sys.argv) > 2:
    MUTANTS = [m for m in MUTANTS if sys.argv[2] in m[0]]
    if not MUTANTS:
        sys.exit("h3 sabotage: no mutant matches " + sys.argv[2])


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
    if isinstance(checks, list):
        checks = dict.fromkeys(BACKENDS, checks)
    expected = collections.Counter((c, b) for b in checks for c in checks[b])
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
