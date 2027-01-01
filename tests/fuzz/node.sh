#!/usr/bin/env bash
# Replay the seeds and the corpus of the targets that navi/js shares with the native clients
# under Node, where `int` has 32 bits.
#
#   node.sh [target...]     default: all that have `js` in targets.txt; another does nothing
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/tests/fuzz"
shared="$(awk '$1 !~ /^#/ && $4 == "js" { print $1 }' "$here/targets.txt" | tr '\n' ' ')"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for target in ${*:-$shared}; do
  case " $shared " in *" $target "*) ;; *) echo "$target: not on js"; continue ;; esac
  mkdir -p "$here/corpus/$target"
  nim js --hints:off -d:nodejs --path:"$root/src" --nimcache:"$work/cache" -o:"$work/$target.js" \
    "$here/fuzz_$target.nim"
  # Not inside `echo`, which would hide that it failed.
  out="$(node "$work/$target.js" "$here/seeds/$target" "$here/corpus/$target")"
  echo "$target: $out"
done
