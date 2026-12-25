# Operations: analyzer health, browser check
Built in: `feat/operator-health`   Date: 2026-12-24
Needs: a CERT or Admin account (permission `manage_settings`) and a CISO account; the app at its normal URL; some analyzer jobs in the last 7 days (submit a few mails and URLs if the stack is quiet). Desktop first, then 390 px wide. Network panel open, filter on `operations`.

## Steps
1. Sign in as CERT. Expect: the sidebar has an "Operations" item under Workspace, below Workflows. Click it. Expect: URL `/operations`, heading "Operations", one request `GET /api/operations/analyzers/` answering 200.
   PASS: item and page. FAIL: no item, or a 403.
2. Read the analyzer table. Expect: one row per analyzer with Source, "failed / jobs" for 24 hours and 7 days, Pending, Last success, Last failure. An analyzer with no jobs reads "no jobs", "none" and "never". With `ai_model` on and a mail analyzed, the AI analyzer shows a Last success time, not "never".
3. Find an analyzer with 5 or more jobs and at least 10% failed. Expect: a chip "N% failing", amber from 10% and red from 25%. An analyzer with fewer than 5 jobs shows no chip, however many failed.
   PASS / FAIL: chip missing, or shown on a thin sample.
3b. (operator) Stop Cortex, submit a URL, set the Cortex stale timeout to 60 s, wait 11 minutes, reload. Expect: the analyzer shows "N timed out" (outlined chip), no "failing" chip for those jobs, and the failures list says "Gave up waiting". An analyzer that answered with an error says "Error". Restore the timeout and start Cortex.
4. Find an analyzer with pending jobs. Expect: "N pending, oldest X" where X reads min, h or d and matches the oldest job's age.
5. Find an analyzer that is switched off in Settings. Expect: a small "Off" chip next to its name.
6. Read "Latest failed analyses". Expect: up to 25 rows, newest first; each case number is a link. Click one. Expect: the Investigation page opens that case's drawer (`/investigation?open=<id>`). Press Back. Expect: Operations again.
   With no failures in 7 days expect the line "No failed analyses in the last 7 days."
7. Wait 60 seconds. Expect: one more request to `/api/operations/analyzers/` and the "updated" time moves. Switch to another tab for 2 minutes and back: the page still shows data, no error.
8. Make a number change: (operator) mark one pending job failed in the admin, wait for the refresh. Expect: that analyzer's failed count goes up by one and the case appears first in the failures list.
9. Sign in as CISO and open `/operations` by typing it. Expect: redirected to Home; no "Operations" item in the sidebar. Direct call `/api/operations/analyzers/` answers 403.
10. Stop the backend (operator) and reload. Expect: the red alert "Could not load the analyzer health." and no table. Start it again; within a minute the table returns without a reload.
11. Phone width (390 px). Expect: the table scrolls sideways inside its frame, the page itself does not.
12. Keyboard only: Tab reaches each case link in order; Enter on one opens the case. Focus ring visible.
13. Dark theme and high contrast: the failing chips, "Off" chip and links are readable.

## Report
step | PASS/FAIL | seen | screenshot
