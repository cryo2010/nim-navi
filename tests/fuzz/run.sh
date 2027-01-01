#!/usr/bin/env bash
# Build and run navi's fuzz targets.
#
#   run.sh [targets]          names, groups or images of targets.txt, comma-separated, or `all`
#                             (default: $NAVI_FUZZ_TARGET, else all)
#   run.sh --list [targets]   print the names; --json as a JSON array (for CI matrices)
#   run.sh --images [targets] print the images that they need
#
#   NAVI_FUZZ_MODE       run       coverage-guided libFuzzer run (default)
#                        replay    run the seeds and the corpus once, any C compiler
#                        merge     shrink the corpus to the inputs that matter
#                        coverage  line coverage of src/ by seeds and corpus (lcov)
#                        minimize  shrink the one input in NAVI_FUZZ_INPUT
#   NAVI_FUZZ_SECONDS    per target (default 60)
#   NAVI_FUZZ_JOBS       worker processes per target (default 1)
#   NAVI_FUZZ_INTENSITY  light | normal | deep (default normal), see README.md
#   NAVI_FUZZ_SEED       libFuzzer's random seed: with one worker, the same seed and the same
#                        corpus make the same inputs (see README.md)
#   NAVI_FUZZ_INPUT      replay/minimize this file or directory instead
#   NAVI_FUZZ_IMAGE      set in the images: only run the targets that are for this one
#
# Each target ends with one line, `== fuzz <target>: ok ==`, `== fuzz <target>: FINDING
# <file> ==`, `== fuzz <target>: NO RUNS ==` or `== fuzz <target>: ERROR ==`, and the whole
# run with `== fuzz: all targets ok ==` or `== fuzz: FAILURES ... ==`. The exit code is 0
# only if all are ok.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/tests/fuzz"

die() { echo "run.sh: $*" >&2; exit 2; }

# The names that `$1` selects, in the order of targets.txt, each once. With `$2`, only those
# of that image.
select_targets() {
  local want name group image only="${2:-}" picked=" "
  local -a wanted
  IFS=', ' read -ra wanted <<< "$1"
  # `fields` must not mean one target here and four there.
  group="$(awk '$1 !~ /^#/ && NF { name[$1] = $2; size[$2]++ }
                END { for (n in name) if (size[n] > 1) print n }' "$here/targets.txt")"
  [ -z "$group" ] || die "both a target and a group of several: $group"
  for want in "${wanted[@]}"; do
    local found=0
    while read -r name group image _; do
      case "$name" in ''|'#'*) continue ;; esac
      if [ "$want" = all ] || [ "$want" = "$name" ] || [ "$want" = "$group" ] ||
         [ "$want" = "$image" ]; then
        found=1
        [ -z "$only" ] || [ "$image" = "$only" ] || continue
        case "$picked" in *" $name "*) ;; *) picked="$picked$name " ;; esac
      fi
    done < "$here/targets.txt"
    if [ "$want" = selftest ]; then                # of the base image, and not in the list
      found=1
      [ -n "$only" ] && [ "$only" != base ] || picked="${picked}selftest "
    fi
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

if [ "${1:-}" = --images ]; then
  select_targets "${2:-${NAVI_FUZZ_TARGET:-all}}" > /dev/null      # ends this, if it is wrong
  for image in $(awk '$1 !~ /^#/ && NF { print $3 }' "$here/targets.txt" | sort -u); do
    [ -z "$(select_targets "${2:-${NAVI_FUZZ_TARGET:-all}}" "$image")" ] || echo "$image"
  done
  exit 0
fi

wanted="${1:-${NAVI_FUZZ_TARGET:-all}}"
image="${NAVI_FUZZ_IMAGE:-}"
targets="$(select_targets "$wanted" "$image")"
[ -n "$targets" ] || die "'$wanted' needs another image than $image (see tests/fuzz/README.md)"
[ "$targets" = "$(select_targets "$wanted")" ] ||
  echo "run.sh: of '$wanted', this image ($image) has $targets"
mode="${NAVI_FUZZ_MODE:-run}"
seconds="${NAVI_FUZZ_SECONDS:-60}"
jobs="${NAVI_FUZZ_JOBS:-1}"
intensity="${NAVI_FUZZ_INTENSITY:-normal}"
seed="${NAVI_FUZZ_SEED:-0}"                      # 0: libFuzzer picks one
only="${NAVI_FUZZ_INPUT:-}"

for n in "$seconds" "$jobs" "$seed"; do
  case "$n" in ''|*[!0-9]*) die "not a number: '$n'" ;; esac
done
seconds=$((10#$seconds)) jobs=$((10#$jobs)) seed=$((10#$seed))      # 08 is not octal
[ "$seconds" -gt 0 ] && [ "$jobs" -gt 0 ] || die "seconds and jobs must be at least 1"
case "$mode" in run|replay|merge|coverage|minimize) ;; *) die "no such mode: '$mode'" ;; esac
case "$intensity" in light|normal|deep) ;; *) die "no such intensity: '$intensity'" ;; esac
[ "$mode" != minimize ] || [ -f "$only" ] || die "minimize needs NAVI_FUZZ_INPUT, a file"
if [ -n "$only" ]; then
  case "$mode" in replay|minimize) ;; *) die "NAVI_FUZZ_INPUT is for replay and minimize" ;; esac
  [ -e "$only" ] || die "no such input: '$only'"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export LSAN_OPTIONS="suppressions=$work/leaks:print_suppressions=0"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
sanitize="-fsanitize=address,undefined -g -fno-omit-frame-pointer"
fuzzer="-DNAVI_LIBFUZZER"                        # fuzzlib.h's name for -d:libfuzzer

# compile <target> <binary> <gcc, clang or "" for any> <compiler flags> <linker flags>
#         <nim options...>
# A target is fuzz_<target>.nim, or fuzz_<target>.cpp for the HTTP/3 client, whose half that
# parses is C++. (With an underscore for a dash, which a Nim module's name cannot have.)
compile() {
  local target="$1" bin="$2" cc="$3" cflags="$4" lflags="$5"; shift 5
  local source="$here/fuzz_${target//-/_}"
  if [ -f "$source.cpp" ]; then
    local cxx=g++ libs="libngtcp2 libngtcp2_crypto_ossl libnghttp3 libssl libcrypto"
    [ "$cc" = clang ] && cxx=clang++
    mkdir -p "$bin.cache"
    # shellcheck disable=SC2046,SC2086
    "$cxx" -std=c++20 -O2 -D_GLIBCXX_ASSERTIONS -I"$root/src/navi/backend" $cflags \
      $(pkg-config --cflags $libs) -c "$source.cpp" -o "$bin.cache/$target.o" &&
      "$cxx" "$bin.cache/$target.o" $lflags $(pkg-config --libs $libs) -o "$bin"
  else
    nim c --mm:orc -d:useMalloc --panics:on --hints:off --path:"$root/src" ${cc:+--cc:"$cc"} \
      --nimcache:"$bin.cache" --passC:"$cflags" --passL:"$lflags" "$@" \
      -o:"$bin" "$source.nim"
  fi
}

# Not -O3: with both sanitizers, GCC 15 then takes the address of a thread-local for null.
build_replay() {
  compile "$1" "$2" "" "-O1 $sanitize" "-fsanitize=address,undefined"
}

build_fuzzer() {
  local without="function"
  # Each of these is a branch at every access: with an event loop that takes half of the
  # time, and hides the branches of navi among them. ASan and Nim's own checks find most of
  # what they do, but not a misaligned access or pointer arithmetic that overflows. For
  # those there is only the replay, which has every check.
  if grep -qs eventloop.nims "$here/fuzz_${1//-/_}.nims"; then
    without="$without,null,alignment,object-size,pointer-overflow"
  fi
  compile "$1" "$2" clang "-fsanitize=fuzzer $sanitize -fno-sanitize=$without $fuzzer" \
    "-fsanitize=fuzzer,address,undefined" --opt:speed --noMain:on -d:libfuzzer
}

# Without the sanitizers, only with the checks of the language: many more inputs per second.
build_fast() {
  compile "$1" "$2" clang "-fsanitize=fuzzer -g $fuzzer" "-fsanitize=fuzzer" \
    --noMain:on -d:libfuzzer -d:release
}

# Each mode below sets `verdict` at its very end. Until then it is ERROR, so that whatever
# goes wrong on the way, `set -e` or not, cannot pass for a success.

# finding <binary> <file>: the verdict for the input that libFuzzer left in $work/found. Fork
# mode loses the report of a crash in its last seconds, so the input runs once more.
finding() {
  local bin="$1" name="$2"
  mkdir -p "$found"
  cp "$work/found"/* "$found"/ || return 1
  echo "== the finding once more =="
  if "$bin" -timeout=10 -rss_limit_mb=2048 "$work/found/$name" 2>&1; then
    echo "It did not fail this time: it may depend on the machine, or on earlier inputs."
  fi
  verdict="FINDING tests/fuzz/findings/$target/$name"
}

# round <binary> <seconds> <libFuzzer options...>: one libFuzzer run. Adds to `runs`.
round() {
  local bin="$1" secs="$2" rc=0 n name; shift 2
  local log="$work/log"
  local -a opts=(-max_total_time="$secs" -timeout=10 -rss_limit_mb=2048 -seed="$seed"
                 -print_final_stats=1 -artifact_prefix="$work/found/")
  [ -f "$here/dict/$target.dict" ] && opts+=(-dict="$here/dict/$target.dict")
  # Fork mode goes on after a hang or an out-of-memory unless told otherwise.
  [ "$jobs" -gt 1 ] && opts+=(-fork="$jobs" -ignore_crashes=0 -ignore_timeouts=0 -ignore_ooms=0)
  "$bin" "${opts[@]}" "$@" "$corpus" "$seeds" 2>&1 | tee "$log" || rc=$?
  n="$(sed -nE 's/^stat::number_of_executed_units: *([0-9]+).*/\1/p; s/^#([0-9]+): cov:.*/\1/p' \
       "$log" | tail -1)"
  runs=$((runs + ${n:-0}))
  name="$(ls "$work/found" | head -1)"
  if [ -n "$name" ]; then finding "$bin" "$name"; return 1; fi      # no further rounds
  return $rc
}

run() {
  local bin="$work/$target" runs=0
  build_fuzzer "$target" "$bin" || return 1
  case "$intensity" in
    light) round "$bin" "$seconds" -max_len=1024 || return 1 ;;
    normal) round "$bin" "$seconds" -max_len=4096 -use_value_profile=1 || return 1 ;;
    deep)
      build_fast "$target" "$bin.fast" || return 1
      local third=$(( (seconds + 2) / 3 ))
      round "$bin" "$third" -max_len=4096 -use_value_profile=1 || return 1
      round "$bin" "$third" -max_len=65536 -len_control=0 || return 1
      round "$bin.fast" "$third" -max_len=4096 || return 1 ;;
  esac
  if [ "$runs" -gt 0 ]; then verdict=ok; else verdict="NO RUNS"; fi
}

# replay_with <binary>: run the seeds and the corpus, or only NAVI_FUZZ_INPUT, once each.
replay_with() {
  local input
  local -a inputs=("$seeds")
  if [ -n "$only" ]; then inputs=("$only")
  elif [ -n "$(ls -A "$corpus")" ]; then inputs+=("$corpus"); fi
  if NAVI_FUZZ_CURRENT="$work/current" "$1" "${inputs[@]}" 2>&1 | tee "$work/log"; then return 0
  elif grep -q '^replayed 0 inputs' "$work/log"; then verdict="NO RUNS"
  elif [ -f "$work/current" ]; then
    input="$(cat "$work/current")"
    verdict="FINDING ${input#"$root"/}"
  fi
  return 1
}

replay() {
  build_replay "$target" "$work/$target" || return 1
  replay_with "$work/$target" || return 1
  verdict=ok
}

merge() {
  local bin="$work/$target" new="$corpus.new" name
  build_fuzzer "$target" "$bin" || return 1
  mkdir "$work/merged" || return 1
  # -use_value_profile as in the runs, or it would drop what only that kept.
  "$bin" -merge=1 -use_value_profile=1 -timeout=10 -rss_limit_mb=2048 \
    -artifact_prefix="$work/found/" "$work/merged" "$corpus" "$seeds" || return 1
  # An input that fails is not in the merged corpus. Keep the old one: after one bad change
  # to navi, most of it could be gone.
  name="$(ls "$work/found" | head -1)"
  if [ -n "$name" ]; then finding "$bin" "$name"; return 1; fi
  # The old corpus goes only once the new one is complete.
  rm -rf "$new" || return 1
  cp -R "$work/merged" "$new" || return 1
  [ -n "$(ls -A "$new")" ] || return 1
  [ "$(ls "$new" | wc -l)" -eq "$(ls "$work/merged" | wc -l)" ] || return 1
  echo "merge: $(ls "$corpus" | wc -l) inputs, now $(ls "$new" | wc -l)"
  mv "$corpus" "$corpus.old" || return 1
  mv "$new" "$corpus" || { mv "$corpus.old" "$corpus"; return 1; }
  rm -rf "$corpus.old"
  verdict=ok
}

coverage() {
  local out="$here/coverage/$target"
  # gcov follows Nim's #line directives, clang's own coverage does not.
  compile "$target" "$work/$target" gcc "--coverage -O0" "--coverage" --debugger:native ||
    return 1
  replay_with "$work/$target" || return 1
  mkdir -p "$out" || return 1
  lcov --quiet --capture --directory "$work/$target.cache" --output-file "$work/all.info" \
    --ignore-errors source,gcov,negative,unused,range,mismatch,inconsistent || return 1
  lcov --quiet --extract "$work/all.info" "$root/src/*" --output-file "$out/coverage.info" \
    --ignore-errors unused,inconsistent,negative || return 1
  genhtml --quiet "$out/coverage.info" --output-directory "$out" \
    --ignore-errors source,inconsistent,negative,range,category || return 1
  lcov --list "$out/coverage.info" --ignore-errors inconsistent,negative || return 1
  verdict=ok
}

minimize() {
  local bin="$work/$target" small="$work/minimized"
  build_fuzzer "$target" "$bin" || return 1
  if "$bin" -timeout=10 -rss_limit_mb=2048 "$only"; then
    echo "$only does not fail, so there is nothing to minimize"
    return 1
  fi
  "$bin" -minimize_crash=1 -max_total_time="$seconds" -timeout=10 -rss_limit_mb=2048 \
    -artifact_prefix="$work/" -exact_artifact_path="$small" "$only" || true
  [ -f "$small" ] || cp "$only" "$small" || return 1          # already as small as it gets
  if "$bin" -timeout=10 -rss_limit_mb=2048 "$small"; then
    echo "the smaller input does not fail"
    return 1
  fi
  mkdir -p "$found" && cp "$small" "$found/minimized" || return 1
  echo "minimized: tests/fuzz/findings/$target/minimized ($(wc -c < "$small") bytes)"
  verdict=ok
}

failed=""
for target in $targets; do
  seeds="$here/seeds/$target"
  corpus="$here/corpus/$target"
  found="$here/findings/$target"
  mkdir -p "$corpus" "$seeds"
  rm -rf "$work"
  mkdir -p "$work/found"
  # libFuzzer's own: the process that starts the workers does not free them.
  echo "leak:fuzzer::FuzzWithFork" > "$work/leaks"
  # Not for Nim, whose runtime keeps some memory to the end.
  leaks=0; [ ! -f "$here/fuzz_${target//-/_}.cpp" ] || leaks=1
  export ASAN_OPTIONS="detect_leaks=$leaks:abort_on_error=1"
  verdict=ERROR
  echo "== fuzz $target: $mode =="
  "$mode" || true
  echo "== fuzz $target: $verdict =="
  [ "$verdict" = ok ] || failed="$failed $target"
done

if [ -n "$failed" ]; then
  echo "== fuzz${NAVI_FUZZ_PART:+ $NAVI_FUZZ_PART}: FAILURES in$failed =="
  exit 1
fi
echo "== fuzz${NAVI_FUZZ_PART:+ $NAVI_FUZZ_PART}: all targets ok =="
