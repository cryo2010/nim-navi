#!/usr/bin/env bash
# Build and run navi's fuzz targets.
#
#   run.sh [targets]          names, groups or images of targets.txt, comma-separated, or `all`
#                             (default: $NAVI_FUZZ_TARGET, else all)
#   run.sh --list [targets]   print the names; --json as a JSON array (for CI matrices)
#
#   NAVI_FUZZ_MODE       run       coverage-guided libFuzzer run (default)
#                        replay    run the seeds and the corpus once, any C compiler
#                        merge     shrink the corpus to the inputs that matter
#                        coverage  line coverage of src/ by seeds and corpus (lcov)
#                        minimize  shrink the one input in NAVI_FUZZ_INPUT
#   NAVI_FUZZ_SECONDS    per target (default 60)
#   NAVI_FUZZ_JOBS       worker processes per target (default 1)
#   NAVI_FUZZ_INTENSITY  light | normal | deep (default normal), see README.md
#   NAVI_FUZZ_SEED       repeat a run: libFuzzer's random seed (exact with one worker only)
#   NAVI_FUZZ_INPUT      replay/minimize this file or directory instead
#
# Each target ends with one line, `== fuzz <target>: ok ==`, `== fuzz <target>: FINDING
# <file> ==`, `== fuzz <target>: NO RUNS ==` or `== fuzz <target>: ERROR ==`, and the whole
# run with `== fuzz: all targets ok ==` or `== fuzz: FAILURES ... ==`. The exit code is 0
# only if all are ok.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/tests/fuzz"

die() { echo "run.sh: $*" >&2; exit 2; }

# The names that `$1` selects, in the order of targets.txt, each once.
select_targets() {
  local want name group image picked=" "
  local -a wanted
  IFS=, read -ra wanted <<< "$1"
  for want in "${wanted[@]}"; do
    local found=0
    while read -r name group image; do
      case "$name" in ''|'#'*) continue ;; esac
      if [ "$want" = all ] || [ "$want" = "$name" ] || [ "$want" = "$group" ] ||
         [ "$want" = "$image" ]; then
        found=1
        case "$picked" in *" $name "*) ;; *) picked="$picked$name " ;; esac
      fi
    done < "$here/targets.txt"
    [ "$want" = selftest ] && { found=1; picked="${picked}selftest "; }
    [ $found = 1 ] || die "no such target or group: '$want' (see tests/fuzz/targets.txt)"
  done
  echo $picked
}

if [ "${1:-}" = --list ] || [ "${1:-}" = --json ]; then
  names="$(select_targets "${2:-all}")"
  if [ "$1" = --list ]; then printf '%s\n' $names
  else printf '["%s"]\n' "$(echo "$names" | sed 's/ /","/g')"; fi
  exit 0
fi

targets="$(select_targets "${1:-${NAVI_FUZZ_TARGET:-all}}")"
mode="${NAVI_FUZZ_MODE:-run}"
seconds="${NAVI_FUZZ_SECONDS:-60}"
jobs="${NAVI_FUZZ_JOBS:-1}"
intensity="${NAVI_FUZZ_INTENSITY:-normal}"
seed="${NAVI_FUZZ_SEED:-0}"                      # 0: libFuzzer picks one
only="${NAVI_FUZZ_INPUT:-}"

for n in "$seconds" "$jobs" "$seed"; do
  case "$n" in ''|*[!0-9]*) die "not a number: '$n'" ;; esac
done
[ "$seconds" -gt 0 ] && [ "$jobs" -gt 0 ] || die "seconds and jobs must be at least 1"
case "$mode" in run|replay|merge|coverage|minimize) ;; *) die "no such mode: '$mode'" ;; esac
case "$intensity" in light|normal|deep) ;; *) die "no such intensity: '$intensity'" ;; esac
[ "$mode" != minimize ] || [ -f "$only" ] || die "minimize needs NAVI_FUZZ_INPUT, a file"
[ -z "$only" ] || [ -e "$only" ] || die "no such input: '$only'"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
sanitize="-fsanitize=address,undefined -g -fno-omit-frame-pointer"

# compile <target> <binary> <nim options...>
compile() {
  local target="$1" bin="$2"; shift 2
  nim c --mm:orc -d:useMalloc --panics:on --hints:off --path:"$root/src" \
    --nimcache:"$bin.cache" "$@" -o:"$bin" "$here/fuzz_$target.nim"
}

build_replay() { compile "$1" "$2" --passC:"$sanitize" --passL:"-fsanitize=address,undefined"; }

build_fuzzer() {
  compile "$1" "$2" --cc:clang --noMain:on -d:libfuzzer \
    --passC:"-fsanitize=fuzzer $sanitize -fno-sanitize=function" \
    --passL:"-fsanitize=fuzzer,address,undefined"
}

# Nim's own checks only: many more inputs per second.
build_fast() {
  compile "$1" "$2" --cc:clang --noMain:on -d:libfuzzer -d:release \
    --passC:"-fsanitize=fuzzer -g" --passL:"-fsanitize=fuzzer"
}

# round <target> <binary> <seconds> <libFuzzer options...>: one libFuzzer run. Sets `runs`.
round() {
  local target="$1" bin="$2" secs="$3" rc=0; shift 3
  local log="$work/log"
  local -a opts=(-max_total_time="$secs" -timeout=10 -rss_limit_mb=2048 -seed="$seed"
                 -print_final_stats=1 -artifact_prefix="$work/found/")
  [ -f "$here/dict/$target.dict" ] && opts+=(-dict="$here/dict/$target.dict")
  # Fork mode goes on after a hang or an out-of-memory unless told otherwise.
  [ "$jobs" -gt 1 ] && opts+=(-fork="$jobs" -ignore_crashes=0 -ignore_timeouts=0 -ignore_ooms=0)
  "$bin" "${opts[@]}" "$@" "$corpus" "$seeds" 2>&1 | tee "$log" || rc=$?
  local n
  n="$(sed -nE 's/^stat::number_of_executed_units: *([0-9]+).*/\1/p; s/^#([0-9]+): cov:.*/\1/p' \
       "$log" | tail -1)"
  runs=$((runs + ${n:-0}))
  return $rc
}

fuzz() {
  local target="$1"
  build_fuzzer "$target" "$work/$target" || return 3
  case "$intensity" in
    light) round "$target" "$work/$target" "$seconds" -max_len=1024 ;;
    normal) round "$target" "$work/$target" "$seconds" -max_len=4096 -use_value_profile=1 ;;
    deep)
      build_fast "$target" "$work/$target.fast" || return 3
      local third=$(( (seconds + 2) / 3 ))
      round "$target" "$work/$target" "$third" -max_len=4096 -use_value_profile=1 &&
        round "$target" "$work/$target" "$third" -max_len=65536 -len_control=0 &&
        round "$target" "$work/$target.fast" "$third" -max_len=4096 ;;
  esac
}

replay() {
  local target="$1" log="$work/log"
  build_replay "$target" "$work/$target" || return 3
  local -a inputs=("$seeds")
  if [ -n "$only" ]; then inputs=("$only")
  elif [ -n "$(ls -A "$corpus")" ]; then inputs+=("$corpus"); fi
  local rc=0
  NAVI_FUZZ_CURRENT="$work/current" "$work/$target" "${inputs[@]}" 2>&1 | tee "$log" || rc=$?
  runs="$(sed -nE 's/^replayed ([0-9]+) inputs/\1/p' "$log")"
  return $rc
}

merge() {
  local target="$1" rc=0
  build_fuzzer "$target" "$work/$target" || return 3
  mkdir "$work/merged"
  # -use_value_profile as in the runs, or it would drop what only that kept. An input that
  # fails is left out.
  "$work/$target" -merge=1 -use_value_profile=1 -timeout=10 -artifact_prefix="$work/" \
    "$work/merged" "$corpus" "$seeds" || rc=$?
  if [ $rc = 0 ] && [ -n "$(ls -A "$work/merged")" ]; then
    echo "merge: $(ls "$corpus" | wc -l) inputs, now $(ls "$work/merged" | wc -l)"
    find "$corpus" -type f -delete
    cp "$work/merged"/* "$corpus"/
    runs=1
  fi
  rm -rf "$work/merged"
  return $rc
}

coverage() {
  local target="$1" out="$here/coverage/$1"
  command -v lcov > /dev/null || die "coverage needs lcov"
  # gcov follows Nim's #line directives, clang's own coverage does not.
  compile "$target" "$work/$target" --cc:gcc --debugger:native \
    --passC:"--coverage" --passL:"--coverage" || return 3
  "$work/$target" "$seeds" "$corpus" | tee "$work/log" || return $?
  runs="$(sed -nE 's/^replayed ([0-9]+) inputs/\1/p' "$work/log")"
  mkdir -p "$out"
  lcov --quiet --capture --directory "$work/$target.cache" --output-file "$work/all.info" \
    --ignore-errors source,gcov,negative,unused,range,mismatch,inconsistent
  lcov --quiet --extract "$work/all.info" "$root/src/*" --output-file "$out/coverage.info" \
    --ignore-errors unused,inconsistent,negative
  genhtml --quiet "$out/coverage.info" --output-directory "$out" \
    --ignore-errors source,inconsistent,negative,range,category
  lcov --list "$out/coverage.info" --ignore-errors inconsistent,negative || true
}

minimize() {
  local target="$1" rc=0
  build_fuzzer "$target" "$work/$target" || return 3
  "$work/$target" -minimize_crash=1 -max_total_time="$seconds" -timeout=10 \
    -exact_artifact_path="$found/minimized" "$only" || rc=$?
  runs=1
  [ -f "$found/minimized" ] || cp "$only" "$found/minimized"      # already as small as it gets
  echo "minimized: $found/minimized ($(wc -c < "$found/minimized") bytes)"
}

failed=""
for target in $targets; do
  seeds="$here/seeds/$target"
  corpus="$here/corpus/$target"
  found="$here/findings/$target"
  mkdir -p "$corpus" "$found" "$seeds"
  rm -rf "$work/found" "$work/current"
  mkdir "$work/found"
  runs=0
  rc=0
  echo "== fuzz $target: $mode =="
  case "$mode" in
    run) fuzz "$target" || rc=$? ;;
    *) "$mode" "$target" || rc=$? ;;
  esac
  verdict=ok
  if [ -n "$(ls -A "$work/found")" ]; then
    cp "$work/found"/* "$found"/
    verdict="FINDING tests/fuzz/findings/$target/$(ls "$work/found" | head -1)"
  elif [ "$mode" = replay ] && [ $rc -ne 0 ] && [ -f "$work/current" ]; then
    input="$(cat "$work/current")"
    verdict="FINDING ${input#"$root"/}"
  fi
  if [ "$verdict" = ok ]; then
    if [ $rc -ne 0 ]; then verdict="ERROR"
    elif [ "${runs:-0}" -eq 0 ]; then verdict="NO RUNS"; fi
  fi
  echo "== fuzz $target: $verdict =="
  [ "$verdict" = ok ] || failed="$failed $target"
  rm -rf "$work/$target"*
done

if [ -n "$failed" ]; then
  echo "== fuzz: FAILURES in$failed =="
  exit 1
fi
echo "== fuzz: all targets ok =="
