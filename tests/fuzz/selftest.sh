#!/usr/bin/env bash
# The runner has to report planted bugs: in a replay, with one worker and with several, which
# libFuzzer runs quite differently, and in `deep`, which has three rounds. In the image:
#   docker run --rm --entrypoint bash navi-fuzz tests/fuzz/selftest.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export NAVI_FUZZ_SECONDS=60

# expect <exit code> <pattern> <what> <NAME=value...>: run the selftest target with these.
expect() {
  local want="$1" pattern="$2" what="$3" rc=0; shift 3
  env "$@" bash "$here/run.sh" selftest > "$work/log" 2>&1 || rc=$?
  if [ $rc != "$want" ] || ! grep -q "^== fuzz selftest: $pattern" "$work/log"; then
    tail -20 "$work/log"
    echo "selftest: $what: wanted '$pattern' and exit code $want, got exit code $rc"
    exit 1
  fi
  echo "selftest: $what: $(grep "^== fuzz selftest: $pattern" "$work/log")"
}

printf 'BUG' > "$work/error"
printf 'DUG' > "$work/defect"
printf 'fine' > "$work/harmless"
expect 0 "ok" "a harmless input" NAVI_FUZZ_MODE=replay NAVI_FUZZ_INPUT="$work/harmless"
for bug in error defect; do
  expect 1 "FINDING $work/$bug ==" "replay of a planted $bug" \
    NAVI_FUZZ_MODE=replay NAVI_FUZZ_INPUT="$work/$bug"
done
expect 1 "FINDING tests/fuzz/findings/selftest/crash-" "one worker" NAVI_FUZZ_JOBS=1
expect 1 "FINDING tests/fuzz/findings/selftest/crash-" "three workers" NAVI_FUZZ_JOBS=3
expect 1 "FINDING tests/fuzz/findings/selftest/crash-" "deep" NAVI_FUZZ_INTENSITY=deep
echo "selftest: ok"
