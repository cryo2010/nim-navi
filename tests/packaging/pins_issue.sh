#!/usr/bin/env bash
# Put the table `pins.py outdated` wrote to FILE into this repository's one "Outdated
# pinned inputs" issue. Run by .github/workflows/pins.yml; needs GH_TOKEN and GH_REPO.
#
#   bash tests/packaging/pins_issue.sh FILE
set -euo pipefail

report="${1:?usage: pins_issue.sh FILE}"
title="Outdated pinned inputs"

# The newest issue with that title that a workflow opened: anybody can use the title.
issue="$(gh issue list --state all --limit 100 --app github-actions \
  --json number,title,state,body \
  --jq "[.[] | select(.title == \"$title\")] | max_by(.number) // empty")"
number="$(jq -r '.number // empty' <<<"$issue")"
state="$(jq -r '.state // empty' <<<"$issue")"

if [ ! -s "$report" ]; then
  if [ "$state" = OPEN ]; then gh issue close "$number"; fi
  echo "nothing is outdated"
  exit 0
fi

body="$(cat "$report")

Move one with \`python3 tests/packaging/pins.py bump NAME\`, or all with \`bump --all\`, after reading its diff. It rewrites every place that repeats the pin. Then open a pull request: its CI is the test. More in \"Pinned inputs\" in TESTING.md."

if [ "$(jq -r '.body // empty' <<<"$issue" | tr -d '\r')" = "$body" ]; then
  echo "issue #$number already says this"
elif [ "$state" = OPEN ]; then
  gh issue edit "$number" --body "$body"
else
  gh issue create --title "$title" --body "$body"
fi
