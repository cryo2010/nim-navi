#!/bin/sh
# Install the Nim packages navi builds and tests with, each at a pinned commit, from
# its own GitHub repository and nothing else. The one place these versions are written.
#
#   sh tests/packaging/nimble_deps.sh [--dir DIR] [package[=commit]...]
#   sh tests/packaging/nimble_deps.sh --fetch PACKAGE DEST
#
# DIR is the nimble directory (default ~/.nimble). A package brings the ones it needs;
# with none named, only the index files below are written. `=commit` replaces the pinned
# commit for one run. --fetch checks PACKAGE's sources out into DEST, without nimble.
#
# Why not `nimble install chronos@4.6.0`: a tag can be moved, nimble runs a package's
# .nimble file as code before anything could compare it with a pin, and nimble exits 0
# when it installed nothing (nim-lang/nimble#1802). Here git fetches the commit, whose
# hash covers every file, and each package must be in DIR/pkgs2 afterwards with those
# files, also one that was there before.
#
# To change a version: python3 tests/packaging/pins.py bump PACKAGE
set -eu

# name, version, commit, repository, packages it needs (comma-separated, - for none)
packages() {
  cat <<'PACKAGES'
checksums 0.2.2 0845c735a9746188b2257ee2cff672eb6ec26e8a https://github.com/nim-lang/checksums -
unittest2 0.3.1 9c14a218c83a3ddfed738af909259bc8ae3e3055 https://github.com/status-im/nim-unittest2 -
results 0.5.1 df8113dda4c2d74d460a8fa98252b0b771bf1f27 https://github.com/arnetheduck/nim-results -
stew 0.7.0 ced574326cf6bf774bc3048e90d863d420c86e32 https://github.com/status-im/nim-stew results,unittest2
bearssl 0.2.15 38a5622be728fb083f6fe55c124502995b2f4e3d https://github.com/status-im/nim-bearssl unittest2
httputils 0.6.0 97eafdb8852c52beeedcf49e1c8d16e4b559d331 https://github.com/status-im/nim-http-utils stew,results,unittest2
chronos 4.6.0 4df99a511ad12ee90fe758004c22d9e6fac83e60 https://github.com/status-im/nim-chronos bearssl,httputils,results,stew,unittest2
cligen 1.13.1 110228e1be4fdf7b0deda80391dacc797d17e1c2 https://github.com/c-blake/cligen -
parsetoml 0.7.2 d297f5a81be2472905d367aa675dcbbca6e7a5d2 https://github.com/NimParsers/parsetoml -
unicodedb 0.14.1 b70aac15a3fdc7647997bd6cd10bccd8b2c00e54 https://github.com/nitely/nim-unicodedb -
regex 0.27.0 a0f1df6a6512340df9ababe59f55140c94a2200f https://github.com/nitely/nim-regex unicodedb
checkmate 0.4.0 f42ff4350768e7aadefe21e84cbb980b2f40540a https://github.com/cryo2010/nim-checkmate cligen,parsetoml,regex
nimcrypto 0.7.3 b3dbc9c4d08e58c5b7bfad6dc7ef2ee52f2f4c08 https://github.com/cheatfate/nimcrypto -
vortex 0.5.0 006b4de688359c7ddb612d87573fc7190ad665ae https://github.com/cryo2010/nim-vortex nimcrypto
zippy 0.10.20 cd562ba43ae8904a4d1ba55611b8a521ef4a179e https://github.com/guzba/zippy -
PACKAGES
}

die() { echo "nimble_deps: $*" >&2; exit 1; }

# Print PACKAGE's row. No awk or sed: some distro images have neither.
row() {
  packages | while read -r name rest; do
    if [ "$name" = "$1" ]; then echo "$name $rest"; fi
  done
}

is_commit() {
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
  [ "${#1}" -eq 40 ]
}

# fetch REPOSITORY COMMIT DEST
fetch() {
  mkdir -p "$3"
  git -C "$3" init -q
  for attempt in 1 2 3 4 5; do
    if GIT_TERMINAL_PROMPT=0 git -C "$3" fetch -q --depth 1 "$1" "$2"; then
      git -C "$3" -c core.autocrlf=false -c advice.detachedHead=false checkout -q "$2"
      return 0
    fi
    echo "nimble_deps: attempt $attempt: could not fetch $2 from $1" >&2
    sleep $((attempt * 3))
  done
  die "could not fetch $2 from $1"
}

# Without these two files nimble asks nim-lang.org for the list of Nim releases, waiting
# 20 s per package when that site is down, then takes the package index from
# raw.githubusercontent.com or nim-lang.org. The fixed index also settles which
# repository a name means. nimble trusts the release list for a day and the index for as
# long as it exists. A package that is not listed still works: nimble fetches the full
# index.
seed() {
  mkdir -p "$dir"
  # Only the Nim that CI and the nimlang/nim images have, so no other is downloaded.
  printf '[{"version":"2.2.10"}]\n' > "$dir/official-nim-releases.json"
  packages | {
    sep='['
    while read -r name _ _ url _; do
      printf '%s{"name":"%s","url":"%s","method":"git","tags":[],"description":"-","license":"-"}' \
        "$sep" "$name" "$url"
      sep=',
'
    done
    printf ']\n'
  } > "$dir/packages_official.json"
}

# check NAME VERSION|any COMMIT: exactly that package is installed, going by its folder's
# name and its metadata. The compiler takes the highest version it finds, a `#branch` before
# any number, and also looks in nimble's old pkgs folder, so another version beside the
# pinned one is a failure too.
check() {
  count=0
  for found in "$dir/pkgs2/$1"-[0-9]* "$dir/pkgs2/$1"-'#'* "$dir/pkgs2/$1" \
               "$dir/pkgs/$1"-[0-9]* "$dir/pkgs/$1"-'#'* "$dir/pkgs/$1"; do
    if [ -d "$found" ]; then count=$((count + 1)); package="$found"; fi
  done
  [ "$count" -eq 1 ] || {
    problem="$count versions of $1 in $dir/pkgs2 and $dir/pkgs, want 1"; return 1; }
  case "$package" in
    "$dir/pkgs2/$1-$2-"*) ;;
    *) [ "$2" = any ] || { problem="${package##*/} is installed, want $2"; return 1; } ;;
  esac
  grep -q "\"vcsRevision\": \"$3\"" "$package/nimblemeta.json" || {
    problem="$package was not built from commit $3"; return 1; }
}

# changes NAME CHECKOUT: print how the package `check` found differs from that checkout.
# nimblemeta.json only says what the files were when they were installed. Not covered: a
# program nimble compiled from them (checkmate).
changes() (
  sources="$2"
  if grep -Eqi '^[[:space:]]*srcDir[[:space:]]*=[[:space:]]*"src"' "$2/$1.nimble"; then
    sources="$2/src"
  fi
  cd "$package"
  find . ! -type d ! -path ./nimblemeta.json | while read -r file; do
    case "$file" in "./$1.out" | "./$1.exe") continue ;; esac
    cmp -s "$file" "$sources/$file" || cmp -s "$file" "$2/$file" ||
      echo "$package/${file#./} is not the file of the pinned commit"
  done
  # What nimble leaves out are whole folders (tests, examples) ...
  cd "$sources"
  find . -name .git -prune -o \( -name '*.nim' -o -name '*.c' -o -name '*.h' \) -print |
    while read -r file; do
      if [ -d "$package/${file%/*}" ] && [ ! -f "$package/$file" ]; then
        echo "$package/${file#./} is missing"
      fi
    done
  # ... so for a folder that is gone, ask the list made when it was installed.
  while read -r line; do
    case "$line" in
      *'\'*) ;;      # a Windows path, not looked at: CI's Windows installs are always fresh
      '"/'*)
      file="${line#??}"
      file="${file%,}"
      file="${file%?}"
      [ -f "$package/$file" ] || echo "$package/$file is missing" ;;
    esac
  done < "$package/nimblemeta.json"
)

# What this run has verified: "name version commit", one to a line, after an empty one.
installed="
"

# install NAME [COMMIT]
install() {
  found_row="$(row "$1")"
  [ -n "$found_row" ] || die "unknown package '$1' (add it to $0)"
  # shellcheck disable=SC2086  # splits the row; positional parameters survive recursion
  set -- $found_row "${2:-}"
  if [ -n "$6" ]; then
    is_commit "$6" || die "'$6' is not a full commit hash"
    set -- "$1" any "$6" "$4" "$5"
  fi
  case "$installed" in *"
$1 $2 $3
"*) return 0 ;; esac
  if [ "$5" != - ]; then
    for need in $(echo "$5" | tr , ' '); do install "$need"; done
  fi
  fetch "$4" "$3" "$work/$1"
  if [ -f "$work/$1/.gitmodules" ]; then   # the commit names theirs
    git -C "$work/$1" -c core.autocrlf=false submodule --quiet update --init --recursive --depth 1
  fi
  if ! check "$1" "$2" "$3"; then
    echo "nimble_deps: installing $1 $2 ($3)"
    # From inside the checkout and with no argument: that installs these sources.
    # Offline, or nimble fetches a newer release of a package that is already there.
    # shellcheck disable=SC2086  # $toolchain is two words, or none
    ( cd "$work/$1" && nimble install -y --offline $toolchain \
        ${named_dir:+"--nimbleDir:$dir"} ) >"$work/log" 2>&1 </dev/null || true
    check "$1" "$2" "$3" || {
      cat "$work/log" >&2
      die "$1 was not installed: $problem"
    }
  fi
  changes "$1" "$work/$1" > "$work/changes" || die "could not compare $package"
  [ ! -s "$work/changes" ] || {
    head -5 "$work/changes" >&2
    die "$1 has been changed since it was installed: remove $package and run this again"
  }
  installed="$installed$1 $2 $3
"
}

dir="$HOME/.nimble"
named_dir=""   # nimble is told only of another one: Git Bash on Windows garbles the option
if [ "${1:-}" = --fetch ]; then
  [ $# -eq 3 ] || die "usage: nimble_deps.sh --fetch PACKAGE DEST"
  dest="$3"
  found_row="$(row "$2")"
  [ -n "$found_row" ] || die "unknown package '$2' (add it to $0)"
  # shellcheck disable=SC2086
  set -- $found_row
  fetch "$4" "$3" "$dest"
  exit 0
fi
if [ "${1:-}" = --dir ]; then
  [ -n "${2:-}" ] || die "--dir needs a directory"
  mkdir -p "$2"
  dir="$(cd "$2" && pwd)"
  named_dir=1
  shift 2
fi

seed
[ $# -gt 0 ] || exit 0
command -v nimble >/dev/null || die "nimble is not on PATH"
work="$(mktemp -d)"
trap 'cd /; rm -rf "$work"' EXIT

# Where `nim` is choosenim's shim, nimble finds no toolchain beside it and wants to
# download one. The compiler knows where it is. (Never the case in CI.)
toolchain=""
lib="$(nim --hints:off --eval:'import std/compilesettings
echo querySetting(SingleValueSetting.libPath)' 2>/dev/null | tail -1)" || lib=""
case "$lib" in
  *" "*) ;;
  /*/lib) if [ -x "${lib%/lib}/bin/nim" ]; then
      toolchain="--useSystemNim --nim:${lib%/lib}/bin/nim"
    fi ;;
esac

for package in "$@"; do
  case "$package" in
    *=) die "'$package' names no commit" ;;      # an empty variable, not the pinned one
    *=*) install "${package%%=*}" "${package#*=}" ;;
    *) install "$package" ;;
  esac
done

# Again at the end: a later install may have added another version of an earlier package.
printf '%s' "$installed" | while read -r name version commit; do
  [ -z "$name" ] || check "$name" "$version" "$commit" || die "$problem"
done
