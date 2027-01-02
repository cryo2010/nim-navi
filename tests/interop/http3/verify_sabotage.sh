#!/usr/bin/env bash
# Proves that verify.sh and hostile.sh can fail: breaks the h3 leg's certificate
# verification, the alert it sends, its use of a host's other addresses, its time limits,
# its handling of socket errors and of a closed client, and what it does about a hostile
# server, one way at a time, and requires the suite to fail in exactly the cases that
# depend on what was broken, on every backend that has it. Runs in the toolchain image:
#   docker run --rm --entrypoint bash navi-h3 tests/interop/http3/verify_sabotage.sh
# With an argument, only the mutants whose description contains it. With `--check` it only
# looks whether every edit still finds its text, which needs nothing but python3: CI does
# that on every push, since the whole run is left to the night.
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
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(sys.argv[1])
# The name in the checks' output, and in NAVI_H3V_BACKENDS.
BACKENDS = {"sync": "sync", "asyncdispatch": "async", "chronos": "chronos"}
CPP = "src/navi/backend/h3client.cpp"
API = "src/navi/backend/api.nim"
QUIC = "src/navi/backend/quic.nim"
ASYNC = "src/navi/backend/quic_async.nim"
CHRONOS = "src/navi/backend/quic_chronos.nim"
LIFETIME = "src/navi/backend/lifetime.nim"
TIMING = "src/navi/backend/timing.nim"
ALTSVC = "src/navi/core/altsvc.nim"
GATE = "src/navi/core/sinkgate.nim"
SYNC_CLIENT = "src/navi.nim"
ASYNC_WS = "src/navi/private/impl_ws.nim"
SYNC_STREAM = "src/navi/private/stream_download.nim"
ASYNC_STREAM = "src/navi/private/impl_stream.nim"
UPLOAD = "src/navi/private/stream_upload.nim"
ASYNC_CLIENT = "src/navi/private/impl_common.nim"
COMMON = "src/navi/backend/quic_common.nim"
ENDING = "src/navi/backend/quic_end.nim"
ASYNC_UPLOAD = "src/navi/private/impl_upload.nim"


def refused(what, code):
    return "%s: refused with X509 code %d, nothing sent" % (what, code)


# The names verify_test.nim gives its checks.
KEPT = ["expired certificate, then a silent address: the rejection is reported",
        "expired certificate, then a refusing address: the rejection is reported"]
LATE = ["a silent address, then an expired certificate: the rejection is reported",
        "a refusing address, then an expired certificate: the rejection is reported"]
SKIPPED = "expired certificate, then a good one: served, nothing sent to the first"
SLOW_WINS = "expired certificate, then a slow good one: served by the slow one"
MANY = "a host with 24 silent addresses: 16 are tried"
MTLS_EXPIRED = "mtls-expired: refused, the client certificate is not sent"
MTLS_PIN = "mtls: wrong SPKI pin, the client certificate is not sent"
MTLS_SENT = ["mtls: sent the client certificate once accepted, verify=true",
             "mtls-expired: sent the client certificate once accepted, verify=false"]
# Material that a mutant does not load is not found to be damaged either.
IN_PART = "a config that OpenSSL would only read in part: refused, nothing sent"
ALT_PIN = "Alt-Svc to an h3 origin with the wrong SPKI pin: refused once, then left alone"
IN_TIME = ["Alt-Svc to a silent h3 origin, only timeouts.%s set: over h2 in time" % limit
           for limit in ("total", "attempt")]
STREAM = {limit: "h3 origin that never answers, timeouts.%s: stream() gives up in time" % limit
          for limit in ("read", "total")}
ONE_ATTEMPT = "h3 origin that never answers, timeouts.attempt: one attempt is one budget"
FALLBACK = {how: "silent h3 origin, then no answer over TCP: the %s has one budget" % how
            for how in ("request", "stream")}
FULL = "h3 origin without room for a stream, then no answer over TCP: one budget"
WS_BUDGET = "WebSocket to a slow server without SETTINGS: one connect budget for it all"
WS_RESET = "ws-reset: the WebSocket open fails, at once"
WS_HANGUP = "ws-hangup: the WebSocket open fails, at once"
DESCRIPTOR = "an open connection holds one descriptor, closed on exec"
HUGE = ["connect timeout %d: served" % ms for ms in (2**63 - 1, (2**63 - 1) // 10**6)]
CANNOT_SEND = ["sending fails with %s: an error, at once" % e for e in ("EPERM", "EMSGSIZE")]
LATE_ICMP = "\"unreachable\" once the server has answered: served"
SEND_LOST = ["sending fails with %s on an open connection: served" % e
             for e in ("ECONNREFUSED", "EPERM", "EMSGSIZE")]
CLOSED = ["closed client: requests open no h3 connection and cache no context",
          "closed client: a WebSocket opens no h3 connection and caches no context"]
CLOSED_BY_CALLBACK = "the verify callback closes the client: its connection is not used"
CLOSE_ENDS = ["closing the client ends the h3 connect of a %s, at once" % what
              for what in ("request", "stream", "WebSocket")]
WS_GIVEN_UP = "a WebSocket given up while it waits for SETTINGS: its connection is closed"
CLOSE_STOPS = "closing the client while its h3 connect waits: no other address is tried"
CLOSE_RACE = ("closing the client as its h3 connect succeeds: "
              "the connection is not handed out")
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
           SKIPPED, SLOW_WINS, MTLS_EXPIRED] + KEPT + LATE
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
# Refused by navi itself.
BY_NAVI = ALL + OWN + [CHOOSES, PIN_KEPT, MTLS_PIN, ALT_PIN, CLOSED_BY_CALLBACK]


def where(checks, only_sync=(), only_async=(), backends=BACKENDS):
    """`checks` on each of `backends`, and those that only sync or only the others have."""
    return {b: checks + list(only_sync if b == "sync" else only_async) for b in backends}

RESULT = "    long vr = SSL_get_verify_result(c->ssl);   // chain + hostname (SSL_set1_host)\n"
NO_VERIFY = "  SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);\n"
CA_FILE = "    if (is_set(t->ca_file)) {\n"
BIND_IP = "        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl),\n"
WANTS = "proc wantsVerify*(tls: TlsConfig): bool = "

ALERT = "      c->close_tls_alert = verify_alert(vr);\n"
STARTED = "  if not d.canStart or (inFlight > 0 and d.staggerMs > 0): return \"\"\n"
IO_ERROR = "  if (c->peer_answered || transient(err)) return 0;\n"
REFUSAL = "    result = h3Refusal(c, name, tls)  #"
LOSERS = "    for a in live: await a.abandon()\n"

# (what is broken, file, text, replacement, the checks that must fail: on every backend,
# or per backend). What two places guard is broken in both: text and replacement are then
# lists, and the file is one too if they differ.
MUTANTS = [
    ("TlsConfig never asks for verification", API,
     WANTS + "not tls.insecureSkipVerify", WANTS + "false", ALL + [IN_PART]),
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
     "    navi_h3_reject_cert(handle)\n", "", OWN + [CHOOSES, PIN_KEPT, MTLS_PIN, ALT_PIN]),
    ("no alert for what OpenSSL refused", CPP,
     "      c->close_tls_alert = alert;\n", "      (void)alert;\n", IN_HANDSHAKE),
    ("only the first address is tried", QUIC,
     "  d.next < d.ips.len and (d.next == 0 or not d.expired)", "  d.next == 0 and d.ips.len > 0",
     where(SILENT_FIRST + REFUSING_FIRST + LATE + [SKIPPED, SLOW_WINS, CHOOSES, FDS],
           [MANY], [CLOSE_RACE, WS_GIVEN_UP])),
    ("the next address waits for the one before it to fail", QUIC,
     STARTED, STARTED.replace(" and d.staggerMs > 0", ""),
     where(SILENT_FIRST + LATE[:1] + [FDS], [MANY], [CLOSE_RACE])),
    ("the last failure is reported, whatever came before", QUIC,
     "  d.failure.keepFailure(e)\n", "  d.failure = e\n",
     KEPT + LATE[:1] + [PIN_KEPT]),
    ("a rejected certificate is not marked as one", QUIC,
     "    if code == naviH3ErrTlsVerify: e.markCertRejection()\n", "",
     KEPT + LATE[:1]),
    ("a rejected pin is not marked as one", QUIC,
     "    e.markCertRejection()\n    raise\n", "    raise\n", [PIN_KEPT, ALT_PIN]),
    ("a refusing address is waited for", CPP, IO_ERROR, "  if (err) return 0;\n",
     ["two refusing addresses: an error, at once"] + CANNOT_SEND),
    ("an ICMP error ends the handshake at any point", CPP,
     IO_ERROR, IO_ERROR.replace("peer_answered", "handshake_done"), [LATE_ICMP]),
    ("a socket error always ends the connection", CPP,
     IO_ERROR, IO_ERROR.replace("c->peer_answered || ", ""), [LATE_ICMP] + SEND_LOST),
    ("a rejection waits for the silent addresses", QUIC,
     "  if d.failure.isCertRejection and d.next >= d.ips.len:\n", "  if false:\n",
     KEPT[:1] + LATE[:1] + [PIN_KEPT]),
    ("a rejection does not wait for a slow address", QUIC,
     "  h3RejectGraceMs* = 2_000\n", "  h3RejectGraceMs* = 0\n",
     [SLOW_WINS, SKIPPED, CHOOSES]),
    ("no limit on the addresses", QUIC,
     "ips[0 ..< min(ips.len, heMaxAddresses)]", "ips", {"sync": [MANY]}),
    ("a refused pin does not mark the alternative broken", QUIC,
     "  e of QuicError or e.isCertRejection\n", "  e of QuicError\n", [ALT_PIN]),
    ("every connection has a wake pipe", CPP, "    c->authority = authority;\n",
     "    c->authority = authority;\n    navi_h3_enable_wake(c.get());\n", [DESCRIPTOR]),
    ("child processes inherit the socket", CPP,
     "  fcntl(sock.fd, F_SETFD, FD_CLOEXEC);", "", [DESCRIPTOR]),
    ("a huge timeout overflows the clock", TIMING,
     "clamp(ms, 0, maxBudgetMs)", "ms", HUGE),
    ("the client's last flight goes out before the check", QUIC,
     "    h3Finish(handle, name, tls)       #",
     "    discard navi_h3_flush(handle)\n    h3Finish(handle, name, tls)       #",
     {"sync": BY_NAVI}),
    ("the client's last flight goes out before the check", ASYNC,
     REFUSAL, "    await step(qc)\n" + REFUSAL, {"asyncdispatch": BY_NAVI}),
    ("the client's last flight goes out before the check", CHRONOS,
     REFUSAL, "    discard await step(qc)\n" + REFUSAL, {"chronos": BY_NAVI}),
    ("the client certificate is ignored", CPP,
     "  if (!apply_client_cert(ctx.get(), t)) return nullptr;\n", "", MTLS_SENT + [IN_PART]),
    ("the handshake may use up the request's budget", ALTSVC,
     "  else: max(1, budgetMs div 2)\n", "  else: budgetMs\n", IN_TIME),
    ("the handshake does not know the request's budget", SYNC_CLIENT,
     "h3ConnectMs(req.settings.connectMs, leftMs())", "req.settings.connectMs",
     {"sync": IN_TIME + [FALLBACK["request"]]}),
    ("the handshake does not know the request's budget", ASYNC_CLIENT,
     "h3ConnectMs(req.settings.connectMs,\n"
     "                                         totalMsFor(req.settings, req)), 0,",
     "req.settings.connectMs, 0,", where(IN_TIME, backends=("asyncdispatch", "chronos"))),
    ("the request gets a budget of its own after the handshake", SYNC_CLIENT,
     "max(1, remainingMs(deadline)) else: 0\n    let origin",
     "budgetMs else: 0\n    let origin", {"sync": [ONE_ATTEMPT]}),
    ("the h2 fallback gets a budget of its own", SYNC_CLIENT,
     "    if fallbackMs > 0:\n", "    if false:\n", {"sync": [FALLBACK["request"]]}),
    ("the h2 fallback of a stream gets a budget of its own", SYNC_STREAM,
     "          if totalMs > 0: totalMs = max(1, remainingMs(deadline))\n", "",
     {"sync": [FALLBACK["stream"], FULL]}),
    ("a streamed read ignores timeouts.read", QUIC,
     "  if c.readMs > 0:\n    let ms", "  if false:\n    let ms", {"sync": [STREAM["read"]]}),
    ("a streamed read ignores timeouts.total", [QUIC, UPLOAD],
     ["  if c.bounded:\n", "      if bounded:\n"], ["  if false:\n", "      if false:\n"],
     {"sync": [STREAM["total"]]}),
    ("a WebSocket gets a second budget after the handshake", QUIC,
     "ends: deadlineAfter(budgetMs)", "ends: deadlineAfter(2 * budgetMs)",
     {"sync": [WS_BUDGET]}),
    ("a stream the server reset is waited for", CPP,
     "    cb.stream_reset = on_stream_reset;\n", "", {"sync": [WS_RESET]}),
    ("a closed connection is waited for", QUIC,
     "      elif navi_h3_draining(h) != 0:\n", "      elif false:\n", {"sync": [WS_HANGUP]}),
    ("a closed client goes on connecting", LIFETIME,
     "not store.isNil and cast[ClientLifetime](store).closed", "false",
     where(CLOSED + [CLOSED_BY_CALLBACK], [], CLOSE_ENDS + [CLOSE_STOPS, CLOSE_RACE])),
    ("a closed client looks the host up", [QUIC, ASYNC, CHRONOS],
     ["  requireOpen(tls.contextStore)\n  dial.resolved(",
      "      requireOpen(tls.contextStore)\n      let gaveUp",
      "  requireOpen(tls.contextStore)\n  let looking"],
     ["  dial.resolved(", "      let gaveUp", "  let looking"], CLOSED[1:]),
    ("a client closed by the verify callback uses the connection", QUIC,
     "  requireOpen(tls.contextStore)       #", "  #", {"sync": [CLOSED_BY_CALLBACK]}),
    ("a race goes on after the client is closed", QUIC,
     "  requireOpen(d.store)\n  let ip", "  let ip",
     where(CLOSE_ENDS + [CLOSE_STOPS], backends=("asyncdispatch", "chronos"))),
    ("closing the client does not end its h3 connects", ASYNC,
     "onClose(tls.contextStore, race.closer)", "AbortHook(nil)", {"asyncdispatch": CLOSE_ENDS}),
    ("a connection is handed out after the client is closed", ASYNC,
     "  if tls.contextStore.isClosed:  ", "  if false:  ", {"asyncdispatch": [CLOSE_RACE]}),
    ("closing the client does not end its h3 connects", CHRONOS,
     "onClose(tls.contextStore, race.closer)", "AbortHook(nil)", {"chronos": CLOSE_ENDS}),
    ("a connection is handed out after the client is closed", CHRONOS,
     "  if tls.contextStore.isClosed:  ", "  if false:  ", {"chronos": [CLOSE_RACE]}),
    ("requests name the alternative, not the origin", QUIC,
     "    if authority.len > 0: authority\n", "    if false: authority\n", VIA_ALT_SVC),
    ("the attempts that lost are left open", QUIC,
     "  finally:\n    for h in live: navi_h3_close(h)\n", "  finally: discard\n",
     {"sync": [FDS]}),
    ("the attempts that lost are left open", ASYNC, LOSERS, "    discard\n",
     {"asyncdispatch": [FDS, CLOSE_RACE] + CLOSE_ENDS}),
    ("the attempts that lost are left open", CHRONOS, LOSERS, "    discard\n",
     {"chronos": ["cancelled while trying the second address: everything is released",
                  FDS, CLOSE_RACE] + CLOSE_ENDS}),
]

# The same for hostile.sh, whose checks are the names of its tests.
HOSTILE = [
    ("an early answer erases the stream that is still sent from", CPP,
     "  s.released = !s.closed;\n", "  s.released = false;\n",
     where(["testLostTail", "testHoard"], only_async=["testUsedUp", "testAbandoned"])),
    ("the server is not told that it gets no more of a request", CPP,
     "  if (!s.closed && !(s.done && !s.reset && s.fin_sent)) {\n", "  if (false) {\n",
     where(["testEarlyAnswer", "testCappedDrip", "testPassedBodies"],
           only_async=["testBusyProducer", "testLargeField"])),
    ("a producer that fails late ends the body", QUIC,
     "      pe.givenUp()\n", "", {"sync": ["testBusyProducer", "testProducerFails"]}),
    ("a buffered response gets no more window", CPP,
     "  if (sp->buffered && !sp->too_large)\n", "  if (false)\n", ["testLargeAnswer"]),
    ("the fields of an interim response are kept", CPP,
     "    s.status = 0;\n    s.resp_headers.clear();\n", "    s.status = 0;\n", ["testInterim"]),
    ("a malformed response closes the connection", CPP,
     "  if (n != NGHTTP3_ERR_MALFORMED_HTTP_HEADER && n != NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING &&\n"
     "      n != NGHTTP3_ERR_QPACK_HEADER_TOO_LARGE)\n", "  if (n != NGHTTP3_ERR_QPACK_HEADER_TOO_LARGE)\n",
     where(["testMalformed", "testErrors", "testLateError"], only_async=["testNoContent"])),
    ("a stream that ends without a response closes the connection", CPP,
     "    if (n == NGHTTP3_ERR_H3_FRAME_UNEXPECTED) n = NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING;\n",
     "", ["testMalformed"]),
    ("a field that nghttp3 drops is dropped", CPP,
     "    if (name.len > 0 && name.base[0] == ':') continue;", "    continue;",
     ["testMalformed", "testErrors"]),
    ("nghttp3 gets to see a field that it has no room for", CPP,
     "      if (took == NGHTTP3_ERR_QPACK_HEADER_TOO_LARGE) r.why = NGHTTP3_ERR_QPACK_HEADER_TOO_LARGE;\n", "",
     where(["testMalformed", "testLargeField"], backends=("asyncdispatch", "chronos"))),
    ("a reset hides that the response was too large", CPP,
     "  if (over(s)) return;        // too large, for one", "  if (s.done) return;  // too large",
     where(["testErrors"], backends=("asyncdispatch", "chronos"))),
    ("what came before a field that is too large is dropped", CPP,
     "    n = feed(std::max(unseen ? seen : seen - 1, fed));\n",
     "    if (!unseen) n = feed(std::max(seen - 1, fed));\n", ["testLargeField"]),
    ("the error of one stream spoils the scan of the others", CPP,
     "      c->fields.reset();      //", "      //",
     where(["testMalformed", "testLargeField"], backends=("asyncdispatch", "chronos"))),
    ("the reset of a stream that must not end is overlooked", CPP,
     "    refuse(c, \"\", n);\n    return NGTCP2_ERR_CALLBACK_FAILURE;\n  }\n  auto it",
     "    return 0;\n  }\n  auto it", ["testCriticalStreams", "testErrors"]),
    ("no stream may end within its type", CPP,
     "  if (fin && rv == NGHTTP3_ERR_H3_GENERAL_PROTOCOL_ERROR)\n", "  if (false)\n",
     ["testCriticalStreams"]),
    ("the server is not told what it did wrong", CPP,
     "ngtcp2_ccerr_set_application_error(&ccerr, c->close_code,",
     "ngtcp2_ccerr_set_application_error(&ccerr, NGHTTP3_H3_NO_ERROR,", ["testCriticalStreams"]),
    ("a read that fails says that the stream is over", ASYNC_STREAM,
     "    if sr.phase == spClosed or sr.failed != nil: raise sr.unreadable\n",
     "    sr.phase = spDrained\n    raise sr.unreadable\n",
     where(["testErrors", "testLateError", "testMalformed", "testFatFields", "testLargeField"],
           backends=("asyncdispatch", "chronos"))),
    ("a key does not make a POST replayable", "src/navi/core/retry.nim",
     "  not req.noReplay and replayable and\n    (isIdempotent(req.verb) or replayableAnyMethod(req, e))\n",
     "  not req.noReplay and replayable and isIdempotent(req.verb)\n",
     ["testKeyedPost", "testRefusals"]),
    ("a header section has no limit", CPP,
     "  if (s.fields <= kMaxFields) return true;\n", "  return true;\n", ["testFatFields"]),
    ("a response that is too large is read to its end", CPP,
     "{ return s.done || s.too_large; }", "{ return s.done; }",
     where(["testCappedDrip", "testCapChanges"], only_async=["testErrors"])),
    ("the body of a response that is not the last is read to its end", GATE,
     "  mayRepeat(g, status) and supersedes(g, head)\n", "  false\n", ["testPassedBodies"]),
    ("a connection without a stream left is kept", CPP,
     "|| used_up(c) ||\n         c->idled", "||\n         c->idled",
     where(["testUsedUp"], backends=("asyncdispatch", "chronos"))),
    ("abandoned requests count for nothing", CPP,
     "s.held = kStreamCost + s.head + s.req_body.size();", "s.held = s.req_body.size();",
     where(["testAbandoned"], backends=("asyncdispatch", "chronos"))),
    ("a connection is written to after a failure", CPP,
     "  if (c->failed) return fail(c);\n  struct Writing {", "  struct Writing {",
     {"sync": ["testFailedWrite"]}),
    ("a header section that was cut off passes for a whole one", CPP,
     "    if (s.too_large != 2) s.headers_done = true;   // cut off: they are not all there\n",
     "    s.headers_done = true;\n", ["testFatFields"]),
    ("a producer is asked again although the server refused the rest", CPP,
     "over(*s) || s->write_shut) return -1;", "over(*s)) return -1;",
     where(["testRefusedBody"], backends=("asyncdispatch", "chronos"))),
    ("a stream with nothing to send holds up the others", CPP,
     "      if (sveccnt == 0 && stream_id < 0 && c->asked) continue;\n", "",
     {"sync": ["testRefusedBody"]}),
    ("a producer that takes its time keeps the connection from being read", CPP,
     "  if (now - c->pulling_since >= kPullBudget) {\n", "  if (false) {\n", ["testRefusedBody"]),
    ("a producer is waited for although the server refused the rest", ENDING,
     "l.held and navi_h3_upload_pending(qc.c, sid) >= 0 or", "l.held or",
     where(["testRefusedBody"], backends=("asyncdispatch", "chronos"))),
    ("an upload never gives the event loop a turn", ASYNC_UPLOAD,
     "      await fairYield()                #", "      #",
     where(["testRefusedBody"], backends=("asyncdispatch", "chronos"))),
    ("datagrams are read for as long as there are any", CPP,
     "constexpr int kMaxDatagrams = 256;", "constexpr int kMaxDatagrams = 2147483647;",
     ["testFlood"]),
    ("everyone who waits for a connection opens another if it is of no use", ASYNC_CLIENT,
     """        if qc == nil or not qc.usable:
          raise newException(QuicError, "navi: the new HTTP/3 connection takes no requests")
""", "", where(["testUnwilling"], backends=("asyncdispatch", "chronos"))),
    ("a connection that nobody can use is left open", COMMON,
     "  if qc.unread.len == 0:\n    qc.alive = false\n    wake(qc)\n", "",
     where(["testUnwilling", "testExpiry", "testDropped"], backends=("asyncdispatch", "chronos"))),
    ("an acknowledgement is no progress", CPP,
     "  if (auto it = c->streams.find(stream_id); it != c->streams.end()) ++it->second.moved;\n"
     "  if (c->h3) nghttp3_conn_add_ack_offset",
     "  if (c->h3) nghttp3_conn_add_ack_offset", ["testSlowUpload"]),
    ("a request that could not be submitted keeps its stream", CPP,
     "    shut_stream(c, sid, NGHTTP3_H3_REQUEST_CANCELLED);\n    c->streams.erase(sid);\n",
     "    c->streams.erase(sid);\n",
     where(["testFailedSubmits"], backends=("asyncdispatch", "chronos"))),
    ("a body whose trailers come after the deadline is ended", QUIC,
     "    let ms = remainingMs(c.deadline)\n", "    let ms = max(1, remainingMs(c.deadline))\n",
     {"sync": ["testProducerFails"]}),
    ("a connection that was idle for too long is used", CPP,
     "used_up(c) ||\n         c->idled || idled_out(c)", "used_up(c)",
     where(["testIdle"], only_async=["testBlockedLoop"])),
    ("a datagram that has waited for long is a sign of life", CPP,
     "  c->idled = c->idled || idled_out(c);\n", "",
     where(["testBlockedLoop"], backends=("asyncdispatch", "chronos"))),
    ("an endpoint that does not answer is asked again", ALTSVC,
     "    else: c.markBroken(scheme, host, port, endpoint)\n", "    else: discard\n",
     ["testUnanswered", "testRefusals", "testProducerNotBlamed", "testUnwilling"]),
    ("one lost connection puts a working endpoint aside", ALTSVC,
     "    if e.failures < 0: e.failures = 0\n    else: c.mark", "    c.mark",
     where(["testUnanswered"], only_sync=["testFailedWrite", "testProducerFails",
                                          "testRefusals"])),
    ("a refusal shows that an endpoint works", CPP,
     "  end_stream(it->second, app_error_code);\n  return 0;\n",
     "  c->answered = true;\n  end_stream(it->second, app_error_code);\n  return 0;\n",
     where(["testRefusals"], only_async=["testProducerNotBlamed", "testUnanswered"])),
    ("a connection stays where the endpoint was", [SYNC_CLIENT, ASYNC_CLIENT],
     ["!= some(pooled.endpoint):\n        client.evictH3(", "and result != some(pooled.endpoint):"],
     ["!= some(pooled.endpoint) and false:\n        client.evictH3(", "and false:"],
     where(["testAltSvc"], only_sync=["testBusyProducer"])),
    ("a connection in use is closed when the endpoint moves", SYNC_CLIENT,
     "if not pooled.busy and client.", "if client.", {"sync": ["testBusyProducer"]}),
    ("a connection that takes no requests is kept until its origin is asked", SYNC_CLIENT,
     " or not conn.accepts)", ")", {"sync": ["testIdle"]}),
    ("a new endpoint is blamed for the one before", ALTSVC,
     ["    if e.endpoint != endpoint: return\n    e.failures = min",
      "    if e.endpoint != endpoint: return\n    if e.failures < 0"],
     ["    e.failures = min", "    if e.failures < 0"],
     where(["testAltSvc"], backends=("asyncdispatch", "chronos"))),
    ("one answer makes up for all later failures", QUIC,
     "s.answered = s.failures < 3", "s.answered = true",
     where(["testRefusals"], backends=("asyncdispatch", "chronos"))),
    ("the endpoint is blamed for a body that fails", QUIC,
     "    not (e.parent of BodyFailure)\n", "    true\n",
     where(["testProducerNotBlamed"], only_sync=["testProducerFails"])),
    ("the answer to a WebSocket is waited for without limit", QUIC,
     "answerToo: connectMs > 0 or totalMs > 0 or readMs <= 0", "answerToo: false",
     ["testSilentWebSocket"]),
    ("the thread of a WebSocket leaves memory on its Nim heap", QUIC,
     "    var eof: cint\n    template deliver",
     "    var eof: cint\n    var kept = newString(64 * 1024)\n    kept[0] = 'x'\n    template deliver",
     {"sync": ["testManyWebSockets"]}),
    ("what nobody received stays in memory", QUIC,
     "    while (let chunk = q.take(wait = false); chunk != nil): c_free(chunk)\n", "",
     {"sync": ["testUnread"]}),
    ("the end of a stream that comes with its type is overlooked", CPP,
     "const bool apart = fin &&", "const bool apart = false &&", ["testLateError"]),
    ("what fails together counts each time", QUIC, "    s.judged = true\n", "",
     where(["testUnanswered"], backends=("asyncdispatch", "chronos"))),
    ("what the caller gives up at once is blamed on the endpoint", ASYNC_CLIENT,
     "inMilliseconds >= limit div 2", "inMilliseconds >= 0",
     where(["testUnanswered"], backends=("asyncdispatch", "chronos"))),
    ("an endpoint that allows no request is asked again", [SYNC_STREAM, ASYNC_STREAM],
     ["            conn.report(client.altSvc, rq.url.host, rq.url.port, failed = true)\n",
      "              newException(QuicError, \"navi HTTP/3: the server allows no stream\"))\n"],
     ["", "              newException(CatchableError, \"\"))\n"], ["testUnanswered"]),
    ("a WebSocket whose handshake times out ends with another error", QUIC,
     "l.timeoutError() else: e\n", "e else: e\n", ["testSilentWebSocket"]),
    ("a new connection counts as idle before its first request", ASYNC_CLIENT,
     "        qc.handOut()\n        client.h3conns", "        client.h3conns",
     {"asyncdispatch": ["testNestedLoop"]}),
    ("a child process waits for its parent's threads", QUIC,
     "    discard pthreadAtfork(nil, nil, forked)\n", "", {"sync": ["testFork"]}),
    ("a child process takes the signals that its parent waits for", QUIC,
     ["    p.checkOurs()\n    p.toNet.put(data)\n", "    if p.inherited: return\n    let ends"],
     ["    p.toNet.put(data)\n", "    let ends"], {"sync": ["testFork"]}),
    ("a child process receives from its parent's WebSocket", QUIC,
     ["    p.checkOurs()\n    if p.readMs", "    p.checkOurs()\n    var left"],
     ["    if p.readMs", "    var left"], {"sync": ["testFork"]}),
]
SUITES = {"verify.sh": MUTANTS, "hostile.sh": HOSTILE}


def edits(names, olds, news):
    """The (file, text, replacement) of each edit of a mutant."""
    if isinstance(olds, str):
        olds, news = [olds], [news]
    if isinstance(names, str):
        names = [names] * len(olds)
    return list(zip(names, olds, news, strict=True))


# Before anything runs: the whole run takes hours, and one stale edit used to end it.
stale = []
for what, names, olds, news, _ in MUTANTS + HOSTILE:
    for name, old, new in edits(names, olds, news):
        found = (ROOT / name).read_text().count(old)
        if found != 1 or old == new:
            stale.append("%s: expected exactly one match in %s, found %d, for:\n%s"
                         % (what, name, found, old))
if stale:
    sys.exit("h3 sabotage: %d edits do not fit the source any more:\n%s"
             % (len(stale), "\n".join(stale)))
if sys.argv[2:] == ["--check"]:
    print("NAVI HTTP/3 VERIFY SABOTAGE: the edits of all %d mutants fit" % len(MUTANTS + HOSTILE))
    sys.exit()

if len(sys.argv) > 2:
    SUITES = {suite: [m for m in mutants if sys.argv[2] in m[0] or sys.argv[2] == suite]
              for suite, mutants in SUITES.items()}
    if not any(SUITES.values()):
        sys.exit("h3 sabotage: no mutant matches " + sys.argv[2])


def run_suite(suite, edit=(), backends=BACKENDS):
    """Run `suite` on `backends` from a fresh, optionally edited copy of the tree.
    Returns its exit code, a Counter of how many checks passed per backend, a Counter of
    (check, backend) failures, the output."""
    with tempfile.TemporaryDirectory(prefix="navi-h3-sabotage-") as tmp:
        tree = pathlib.Path(tmp, "navi")
        shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns(".git", "nimcache"))
        for name, old, new in edit:
            (tree / name).write_text((tree / name).read_text().replace(old, new))
        env = dict(os.environ, NAVI_H3V_BACKENDS=" ".join(BACKENDS[b] for b in backends))
        r = subprocess.run(["bash", str(tree / "tests/interop/http3" / suite)], env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, errors="replace")
    failed = collections.Counter(
        re.findall(r"^FAIL: (.*?) \((%s)\): " % "|".join(BACKENDS), r.stdout, re.M))
    passed = collections.Counter(
        re.findall(r"^ok: .* \((%s)\)$" % "|".join(BACKENDS), r.stdout, re.M))
    return r.returncode, passed, failed, r.stdout


start = time.monotonic()
ran_mutants = survived = 0
for suite, mutants in SUITES.items():
    if not mutants:
        continue
    code, total, failed, out = run_suite(suite)
    if code != 0 or failed or not re.search(r"^NAVI HTTP/3 (VERIFY|HOSTILE) OK\b", out, re.M):
        sys.exit("%s\nh3 sabotage: the unmodified tree does not pass %s" % (out, suite))
    print("%s: %d checks pass" % (suite, total.total()), flush=True)
    for what, names, olds, news, checks in mutants:
        if isinstance(checks, list):
            checks = where(checks)
        code, passed, failed, out = run_suite(suite, edits(names, olds, news), checks)
        ran_mutants += 1
        ran = passed + collections.Counter(b for _, b in failed.elements())
        expected = collections.Counter((c, b) for b in checks for c in checks[b])
        if code != 0 and failed == expected and all(ran[b] == total[b] for b in checks):
            print("caught: %s (%d checks failed)" % (what, failed.total()), flush=True)
            continue
        survived += 1
        print(out)
        print("NOT CAUGHT: %s: exit %d, %d passed, %d failed, of %d" % (
            what, code, passed.total(), failed.total(), sum(total[b] for b in checks)))
        for check, backend in sorted((expected - failed).elements()):
            print("  should have failed: %s (%s)" % (check, backend))
        for check, backend in sorted((failed - expected).elements()):
            print("  should have passed: %s (%s)" % (check, backend), flush=True)

if survived:
    sys.exit("h3 sabotage: %d of %d mutants not caught as expected" % (survived, ran_mutants))
print("NAVI HTTP/3 VERIFY SABOTAGE OK (%d mutants, %ds)" % (ran_mutants, time.monotonic() - start))
PY
