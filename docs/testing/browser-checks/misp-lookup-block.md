# Known in MISP check: browser check
Built in: `feat/misp-lookup-block`   Date: 2026-12-24
Needs: an account with `manage_workflows`; the MISP connector on, with a reachable primary instance holding one made-up event (not named like a Suspicious one) with a to_ids URL; a finished mail case whose mail has that URL. Changes data: saves a draft workflow and switches the MISP connector off and on; delete the draft after.

## Steps
1. Open Workflows, copy the starter workflow and add a check. Expect: "Known in MISP" with its one-line description in the list of checks.
2. Link it in, then try the draft on the case. Expect: a result on the link with 1 hit, 10 points and the MISP event number; no event name anywhere.
3. Add a condition on its `hits` output. Expect: the editor offers it as a number output.
4. Try a case whose mail holds nothing MISP knows. Expect: no data on each value, no error.
5. Turn the MISP connector off (Settings > Connectors) and try the first case again. Expect: the block is skipped, "MISP is not set up or is turned off".
6. Turn the connector back on and delete the draft.

## Report
step | PASS/FAIL | seen | screenshot
