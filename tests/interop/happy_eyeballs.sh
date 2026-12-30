#!/usr/bin/env bash
# Happy Eyeballs (RFC 8305): stand up a good TLS server on 127.0.0.1 and hand navi
# a blackholed first address (192.0.2.1, RFC 5737 TEST-NET-1, whose SYN is dropped
# so the connect hangs). navi must race the addresses and reach the good one in
# ~the attempt delay rather than stalling on the blackhole. An address that answers
# "no route to host" is passed over at once. Needs openssl.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tests/interop/_win.sh"   # navi_certgen / navi_subj / navi_rmtree
command -v openssl >/dev/null || { echo "openssl required"; exit 127; }

work="$(mktemp -d)"
srv=""
unreachable=""
reject=(INPUT -d 127.0.0.66 -j REJECT --reject-with icmp-host-unreachable)
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi; }
cleanup() {
  [ -n "$srv" ] && kill "$srv" 2>/dev/null || true
  [ -n "$unreachable" ] && as_root iptables -D "${reject[@]}" || true
  rm -rf "$work"
}
trap cleanup EXIT

port=9475
blackhole=192.0.2.1
navi_certgen "$work/key.pem" "$work/cert.pem" 127.0.0.1 "IP:127.0.0.1"

openssl s_server -key "$work/key.pem" -cert "$work/cert.pem" \
  -accept "$port" -www -quiet >/dev/null 2>&1 &
srv=$!

ready=""
for _ in $(seq 1 60); do
  if echo | openssl s_client -connect "127.0.0.1:$port" 2>/dev/null | grep -q "BEGIN CERT"; then
    ready=1; break
  fi
  sleep 0.2
done
[ -n "$ready" ] || { echo "good TLS server not ready on 127.0.0.1:$port"; exit 1; }

# An address that answers with an ICMP error (#508) takes a firewall rule, so only where
# that is nobody's own machine: in CI, or as root in a container.
if [ "$(uname)" = Linux ] && { [ -n "${CI:-}" ] || [ -f /.dockerenv ]; } &&
   as_root iptables -A "${reject[@]}"; then
  unreachable=127.0.0.66
elif [ "$(uname)" = Linux ] && [ -n "${CI:-}" ]; then
  echo "iptables failed, and nothing else tests an unreachable address"; exit 1
else
  echo "note: no iptables here; skipping the unreachable address"
fi
export NAVI_HE_UNREACHABLE="$unreachable"

export NAVI_HE_CERT="$work/cert.pem" NAVI_HE_PORT="$port" NAVI_HE_BLACKHOLE="$blackhole"
echo "== Happy Eyeballs: blackhole $blackhole + good 127.0.0.1:$port =="
nim c -r --path:"$root/src" -d:ssl --hints:off "$root/tests/interop/happy_eyeballs.nim"
nim c -r --path:"$root/src" -d:ssl --hints:off "$root/tests/interop/happy_eyeballs_async.nim"
# The chronos leg needs the chronos package. Run it strictly when installed (so a
# real regression fails CI); skip with a note where chronos is absent.
if navi_have_chronos; then
  nim c -r --path:"$root/src" --hints:off "$root/tests/interop/happy_eyeballs_chronos.nim"
else
  echo "note: chronos not installed; skipping the chronos Happy Eyeballs leg"
fi
