#!/usr/bin/env bash
# Real mails, mail archives and generated datasets must never be tracked in git.
# Fails and names each tracked file that matches the forbidden patterns (any letter case) and is not on
# the allow-list (exact, case-sensitive). Checks the whole repository, from any folder inside it.
set -euo pipefail

top=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "not inside a git repository" >&2; exit 2; }
cd "$top"

list=$(mktemp)
trap 'rm -f "$list"' EXIT
git ls-files -z > "$list"  # set -e: a failing git stops the check here

forbidden='(\.(eml|msg|mbox|7z)$|(^|/)corpora/|dataset[^/]*\.csv$)'
allowed='^(Suspicious/Suspicious/case_handler/demo_mails/0[1-6]-[^/]*\.eml|email-feeder/tests/fixtures/sample\.msg)$'

fail=0
while IFS= read -r -d '' path; do
  lower=${path,,}
  if [[ "$lower" =~ $forbidden ]] && ! [[ "$path" =~ $allowed ]]; then
    echo "FORBIDDEN tracked mail or dataset: $path" >&2
    fail=1
  fi
done < "$list"

if [ "$fail" -ne 0 ]; then
  echo "Remove these from the index (git rm --cached) and keep real mail and datasets outside the repository." >&2
  exit 1
fi
echo "ok: no tracked mail or dataset outside the allow-list"
