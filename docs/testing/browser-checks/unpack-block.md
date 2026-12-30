# Inside archives check: browser check
Built in: `feat/unpack-block`   Date: 2026-12-24
Needs: an account with `manage_workflows`; a finished mail case whose mail has a zip holding a made-up text file, and one with a password-protected zip. Changes data: saves a draft workflow; delete it after.

## Steps
1. Open Workflows, copy the starter workflow and add a check. Expect: "Inside archives" with its one-line description in the list of checks.
2. Link it in, then try the draft on the first case. Expect: one result for the archive, with the number of files and links; no inner file name anywhere.
3. Try it on the second case with the password absent from the mail. Expect: the block says an archive was not fully opened (password).
4. Add a condition on its `not_opened` output. Expect: the editor offers it as a yes/no output.
5. Try a case with no archive. Expect: nothing to check, no error.
6. Delete the draft.

## Report
step | PASS/FAIL | seen | screenshot
