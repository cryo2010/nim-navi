#!/usr/bin/env bash
# Proves that tls_conformance.sh can fail. Each mutation breaks one part of navi's
# certificate verification in a private copy of the tree, and the suite must then
# fail, for exactly the cases that part protects. An unmutated copy must pass first.
# The mutations and what each must be caught by are in tls_sabotage.py.
#
#   bash tests/interop/tls_sabotage.sh [mutation ...]
#
# Linux or macOS. Same prerequisites and knobs as tls_conformance.sh. The checkout
# itself is only read.
#
# The copy is the whole tracked tree, not just src/: nim.cfg says --path:"src",
# which beats --path on the command line, so a suite started from the checkout would
# compile the checkout's own, unmutated source and every mutation would look caught
# by nothing. For the same reason no directory above the copy may hold a nim config.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tests/interop/_win.sh"
abort() { echo "tls_sabotage: $*" >&2; exit 3; }
[ -z "$navi_on_windows" ] || abort "runs on Linux and macOS only"
[ -z "${NAVI_TLS_SKIP_CHRONOS:-}" ] || abort "needs every backend"

work="$(cd "$(mktemp -d)" && pwd -P)"
trap 'navi_rmtree "$work"' EXIT

dir="$work"
while :; do
  for cfg in nim.cfg config.nims nimble.paths; do
    [ ! -e "$dir/$cfg" ] || abort "$dir/$cfg would apply to the copy; set TMPDIR elsewhere"
  done
  [ "$dir" != / ] || break
  dir="$(dirname "$dir")"
done

mkdir "$work/tree"
git -C "$root" ls-files -z >"$work/files" || abort "needs a git checkout"
[ -s "$work/files" ] || abort "git lists no tracked files"
tar -C "$root" --null -T "$work/files" -cf - | tar -C "$work/tree" -xf -

"${NAVI_PYTHON:-python3}" -I "$root/tests/interop/tls_sabotage.py" \
  "$work/tree" "$work/nimcache" "$@"
