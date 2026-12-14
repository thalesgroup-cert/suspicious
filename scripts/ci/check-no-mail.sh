#!/usr/bin/env bash
# Real mails, mail archives and generated datasets must never be tracked in git.
# Fails and names each tracked file that matches the forbidden patterns and is not on the allow-list.
# Runs in the repository it is invoked from (uses the git index, so staged files count too).
set -euo pipefail

forbidden='(\.(eml|msg|mbox|7z)$|(^|/)corpora/|dataset[^/]*\.csv$)'
allowed='^(Suspicious/Suspicious/case_handler/demo_mails/0[1-6]-[^/]*\.eml|email-feeder/tests/fixtures/sample\.msg)$'

fail=0
while IFS= read -r -d '' path; do
  if [[ "$path" =~ $forbidden ]] && ! [[ "$path" =~ $allowed ]]; then
    echo "FORBIDDEN tracked mail or dataset: $path" >&2
    fail=1
  fi
done < <(git ls-files -z)

if [ "$fail" -ne 0 ]; then
  echo "Remove these from the index (git rm --cached) and keep real mail and datasets outside the repository." >&2
  exit 1
fi
echo "ok: no tracked mail or dataset outside the allow-list"
