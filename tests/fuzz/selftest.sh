#!/usr/bin/env bash
# Does run.sh report every kind of failure, and a broken run as broken? In the image:
#   docker run --rm --entrypoint bash navi-fuzz tests/fuzz/selftest.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
corpus="$here/corpus/selftest"
found="$here/findings/selftest"
trap 'rm -rf "$work" "$corpus" "$found"' EXIT

# expect <exit code> <pattern> <what> <NAME=value...>: run the selftest target with these.
# The run must end with a verdict of that pattern, and with the summary that goes with it.
expect() {
  local want="$1" pattern="$2" what="$3" rc=0 summary="FAILURES in selftest"; shift 3
  [ "$want" = 1 ] || summary="all targets ok"
  env NAVI_FUZZ_SECONDS=60 "$@" bash "$here/run.sh" selftest > "$work/log" 2>&1 || rc=$?
  if [ $rc != "$want" ] || ! grep -q "^== fuzz selftest: $pattern" "$work/log" ||
     [ "$(tail -1 "$work/log")" != "== fuzz: $summary ==" ]; then
    tail -20 "$work/log"
    echo "selftest: $what: wanted '$pattern' and exit code $want, got exit code $rc"
    exit 1
  fi
  echo "selftest: $what: $(grep "^== fuzz selftest: $pattern" "$work/log")"
}

# planted <what>: the log of the last run says why it failed.
planted() {
  grep -q "$1" "$work/log" || { tail -20 "$work/log"; echo "selftest: no '$1' in the log"; exit 1; }
}

bug="$work/bug" harmless="$work/harmless"
printf 'xUGyyyyy' > "$bug"
printf 'fine' > "$harmless"
file="FINDING tests/fuzz/findings/selftest"

expect 0 ok "replay of a harmless input" NAVI_FUZZ_MODE=replay NAVI_FUZZ_INPUT="$harmless"
for kind in error defect; do
  expect 1 "FINDING $bug ==" "replay of a planted $kind" \
    NAVI_FUZZ_MODE=replay NAVI_FUZZ_INPUT="$bug" NAVI_FUZZ_SELFTEST=$kind
  planted "planted"
done
expect 1 "$file/crash-" "a planted error" NAVI_FUZZ_SELFTEST=error
planted "undocumented IOError: planted"
for jobs in 1 3; do
  expect 1 "$file/crash-" "a planted defect, $jobs workers" \
    NAVI_FUZZ_SELFTEST=defect NAVI_FUZZ_JOBS=$jobs
  planted "planted"
  expect 1 "$file/timeout-" "a planted hang, $jobs workers" \
    NAVI_FUZZ_SELFTEST=hang NAVI_FUZZ_JOBS=$jobs
  expect 1 "$file/oom-" "planted use of memory, $jobs workers" \
    NAVI_FUZZ_SELFTEST=memory NAVI_FUZZ_JOBS=$jobs
done
expect 1 "$file/crash-" "a bug for the last round of deep" \
  NAVI_FUZZ_SELFTEST=fast NAVI_FUZZ_INTENSITY=deep
expect 0 ok "seconds with a leading zero" NAVI_FUZZ_SECONDS=08 NAVI_FUZZ_INTENSITY=deep

# The other modes, with a corpus that has the bug in it, and nothing from the runs above.
rm -rf "$corpus"
mkdir -p "$corpus"
cp "$harmless" "$bug" "$corpus"/
expect 1 "$file/crash-" "merge meets a planted defect" \
  NAVI_FUZZ_MODE=merge NAVI_FUZZ_SELFTEST=defect
[ -f "$corpus/bug" ] && [ -f "$corpus/harmless" ] ||
  { echo "selftest: merge has lost the corpus"; exit 1; }
cp "$bug" "$corpus"/
expect 1 "FINDING tests/fuzz/corpus/selftest/bug ==" "coverage meets a planted defect" \
  NAVI_FUZZ_MODE=coverage NAVI_FUZZ_SELFTEST=defect
expect 0 ok minimize NAVI_FUZZ_MODE=minimize NAVI_FUZZ_INPUT="$bug" NAVI_FUZZ_SELFTEST=defect
[ "$(wc -c < "$found/minimized")" -le 3 ] || { echo "selftest: not minimized"; exit 1; }
expect 1 ERROR "minimize of a harmless input" NAVI_FUZZ_MODE=minimize NAVI_FUZZ_INPUT="$harmless"

# A tool that fails. cp first: that is where a merge could lose the corpus.
mkdir "$work/bin"
for tool in cp genhtml; do
  printf '#!/bin/sh\nexit 1\n' > "$work/bin/$tool"
  chmod +x "$work/bin/$tool"
done
before="$(ls "$corpus")"
expect 1 ERROR "merge without cp" NAVI_FUZZ_MODE=merge PATH="$work/bin:$PATH"
[ "$(ls "$corpus")" = "$before" ] || { echo "selftest: merge has lost the corpus"; exit 1; }
expect 1 ERROR "coverage without genhtml" NAVI_FUZZ_MODE=coverage PATH="$work/bin:$PATH"

# node.sh, with a node that fails as it does for a failed doAssert.
printf '#!/bin/sh\necho "Error: planted"\nexit 1\n' > "$work/bin/node"
chmod +x "$work/bin/node"
if PATH="$work/bin:$PATH" bash "$here/node.sh" sse > "$work/log" 2>&1; then
  echo "selftest: node.sh passes although node fails"; exit 1
fi
echo "selftest: ok"
