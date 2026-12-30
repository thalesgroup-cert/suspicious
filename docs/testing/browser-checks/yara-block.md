# YARA rules check: browser check
Built in: `feat/yara-block`   Date: 2026-12-25
Needs: an account with `manage_workflows`; a finished mail case whose mail has a made-up HTML attachment holding a password form that posts to `https://collect.example.com/`. Changes data: saves a draft workflow; delete it after.

## Steps
1. Open Workflows, copy the starter workflow and add a check. Expect: "YARA rules" with its one-line description in the list of checks.
2. Link it in, then try the draft on the case. Expect: the attachment with 1 match, 8 points and "shipped/password_form"; no file name and no mail text.
3. Add a condition on its `matches` output. Expect: the editor offers it as a number output.
4. Try a case with a plain mail. Expect: 0 matches on the body, no error.
5. Delete the draft.

## Report
step | PASS/FAIL | seen | screenshot
