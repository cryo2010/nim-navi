#!/bin/sh
# Give nimble its two index files, so installing navi's dependencies needs the
# packages' own GitHub repositories and nothing else.
#
#   sh tests/packaging/nimble_seed.sh [nimble dir, default ~/.nimble]
#
# Without them nimble asks nim-lang.org for the list of Nim releases and waits 20 s per
# package when that site is down. It then takes the package index from
# raw.githubusercontent.com, falling back to nim-lang.org, and exits 0 having installed
# nothing when both fail. The fixed index also settles which repository a name means.
#
# nimble trusts the release list for a day, and the package index for as long as it
# exists. A package that is not listed still works: nimble fetches the full index.
set -eu
dir="${1:-$HOME/.nimble}"
mkdir -p "$dir"

# Only the Nim that CI and the nimlang/nim images have, so no other is ever downloaded.
printf '[{"version":"2.2.10"}]\n' > "$dir/official-nim-releases.json"

sep='['
while read -r name url; do
  printf '%s{"name":"%s","url":"%s","method":"git","tags":[],"description":"-","license":"-"}' \
    "$sep" "$name" "$url"
  sep=',
'
done > "$dir/packages_official.json" <<'PACKAGES'
checksums https://github.com/nim-lang/checksums
chronos https://github.com/status-im/nim-chronos
bearssl https://github.com/status-im/nim-bearssl
httputils https://github.com/status-im/nim-http-utils
results https://github.com/arnetheduck/nim-results
stew https://github.com/status-im/nim-stew
unittest2 https://github.com/status-im/nim-unittest2
cligen https://github.com/c-blake/cligen.git
parsetoml https://github.com/NimParsers/parsetoml.git
regex https://github.com/nitely/nim-regex
unicodedb https://github.com/nitely/nim-unicodedb
PACKAGES
printf ']\n' >> "$dir/packages_official.json"
