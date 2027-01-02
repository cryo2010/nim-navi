#!/usr/bin/env bash
# Open an issue for each job of a fuzz.yml run that failed, or comment on the one that is open
# already. Run by that workflow; needs GH_TOKEN, GH_REPO, RUN_ID and RUN_ATTEMPT.
#
# The issue is public, and a finding may be a vulnerability (SECURITY.md): it says where to look
# and how to replay the input, not what the input does. Nothing closes it by itself: a night
# without a finding does not show that the bug is gone.
set -euo pipefail

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Every job that has ended otherwise than well; one that took too long counts as cancelled.
gh api --paginate "repos/$GH_REPO/actions/runs/$RUN_ID/attempts/$RUN_ATTEMPT/jobs?per_page=100" --jq \
  '.jobs[] | select(.conclusion // "success" | IN("success", "skipped", "neutral") | not)' > "$work/jobs"
jq -r '[.id, .conclusion, .html_url, .name] | @tsv' "$work/jobs" > "$work/failed"

while IFS=$'\t' read -r id conclusion url name <&3; do
  target="$(sed -nE 's/^fuzz ([a-z0-9-]+) \(long\)$/\1/p' <<< "$name")"
  title="Nightly fuzz: ${target:-$name}"
  step="$(jq -r --argjson id "$id" 'select(.id == $id) | [.steps[]? | select(.conclusion == "failure") | .name]
                                    | join(", ")' "$work/jobs")"
  # GitHub has no log of a machine that it has lost. (Without the flag, gh refuses colours.)
  gh api --allow-escape-sequences "repos/$GH_REPO/actions/jobs/$id/logs" > "$work/log" || : > "$work/log"
  input="$(grep -aoE "== fuzz ${target:-none}: FINDING tests/fuzz/findings/[a-z0-9-]+/[A-Za-z0-9_.-]+ ==" "$work/log" |
             sed -nE '1s/.* FINDING (.*) ==$/\1/p' || true)"
  {
    if [ -n "$input" ]; then
      echo "The fuzz target \`$target\` has found an input that fails: [log]($url)."
      echo
      echo "To replay it (the artifact is kept for 90 days):"
      echo
      echo '```'
      echo "gh run download $RUN_ID -n fuzz-$target-finding -D tests/fuzz/findings"
      echo "NAVI_FUZZ_TARGET=$target NAVI_FUZZ_MODE=replay NAVI_FUZZ_INPUT=$input nimble fuzz"
      echo '```'
      echo
      echo "Decide first whether navi or the target is wrong: see \"When something is found\" in \`tests/fuzz/README.md\`. If it is a vulnerability, keep the details in a private advisory (\`SECURITY.md\`)."
    else
      if [ -s "$work/log" ]; then
        echo "The job \`$name\` ended without a finding, but not well (\`$conclusion\`): [log]($url)."
      else
        echo "The job \`$name\` did not end well (\`$conclusion\`), and its log could not be read, so there may be a finding: [log]($url)."
      fi
      echo
      echo "Failed step: ${step:-none; GitHub may have stopped the job or lost the machine}."
    fi
  } > "$work/body"

  # Only one that a workflow opened: anybody can use the title. (`--app` finds nothing.)
  number="$(gh issue list --state open --limit 1000 --json number,title,author \
    --jq "[.[] | select(.title == \"$title\" and .author.login == \"app/github-actions\") | .number] | max // empty")"
  if [ -n "$number" ]; then gh issue comment "$number" --body-file "$work/body"
  else gh issue create --title "$title" --body-file "$work/body"; fi
done 3< "$work/failed"
echo "failed jobs: $(wc -l < "$work/failed")"
