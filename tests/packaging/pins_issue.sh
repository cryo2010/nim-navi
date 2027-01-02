#!/usr/bin/env bash
# Put the Markdown that pins.py wrote to FILE into this repository's one issue with TITLE.
# Run by .github/workflows/pins.yml; needs GH_TOKEN and GH_REPO.
#
#   bash tests/packaging/pins_issue.sh FILE [TITLE]
set -euo pipefail

report="${1:?usage: pins_issue.sh FILE [TITLE]}"
title="${2:-Outdated pinned inputs}"
nothing="Nothing to report."

# The newest issue with that title that a workflow opened: anybody can use the title.
# (`--app` finds nothing: GitHub does not know the name that gh sends for it.)
issue="$(gh issue list --state all --limit 1000 --json number,title,state,body,author \
  --jq "[.[] | select(.title == \"$title\" and .author.login == \"app/github-actions\")] | max_by(.number) // empty")"
number="$(jq -r '.number // empty' <<<"$issue")"
state="$(jq -r '.state // empty' <<<"$issue")"
said="$(jq -r '.body // empty' <<<"$issue" | tr -d '\r')"

if [ ! -s "$report" ]; then
  # Forget the old list first. A closed issue that still has it means that a person has
  # dismissed it, so the same list would never be reported again, not even when a bump that
  # cleared it was reverted.
  if [ -n "$number" ] && [ "$said" != "$nothing" ]; then gh issue edit "$number" --body "$nothing"; fi
  if [ "$state" = OPEN ]; then gh issue close "$number"; fi
  echo "nothing to report"
  exit 0
fi

body="$(cat "$report")"
if [ "$title" = "Outdated pinned inputs" ]; then
  body="$body

Move one with \`python3 tests/packaging/pins.py bump NAME\`, or all with \`bump --all\`, after reading its diff. It rewrites every place that repeats the pin. Then open a pull request: its CI is the test. More in \"Pinned inputs\" in TESTING.md."
fi

if [ "$said" = "$body" ]; then
  echo "issue #$number already says this"
elif [ "$state" = OPEN ]; then
  gh issue edit "$number" --body "$body"
else
  gh issue create --title "$title" --body "$body"
fi
