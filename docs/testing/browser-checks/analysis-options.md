# Analysis options: browser check
Built in: `feat/analysis-settings`   Date: 2026-12-25
Needs: an Admin or CERT account and an account with neither role; `/settings/analysis_options`; 1280 px window. Network panel open, filter on `analysis`. Changes data: note each value before you change it and press Reset when done.

## Steps
1. Open Settings, section "Analysis options" under Scoring. Expect: four groups (URL analysis, Analysis volume, Re-checks, Mail trust and detection), each option with help text and a "Default:" line.
   PASS: 18 options, every Save disabled. FAIL: a missing group, raw JSON, or an enabled Save before any edit.
2. Set "Links analyzed per domain" to 3, press Save, reload the page. Expect: `PUT .../analysis/url_analysis.max_per_domain/` 200, value 3 after reload, "Changed by <you>" under it.
3. Press Reset on the same option. Expect: `DELETE` 200, the default value back, "Reset by <you>", Reset disabled.
4. Enter 500 in the same field and Save. Expect: "At most 100." under the option, 500 still in the field, nothing changed after reload.
5. In "Suspicious domain endings" type `.ZIP`, an empty line, then `mov`; Save. Expect: the field shows `zip` and `mov` on two lines. Reset.
6. Set "Verdict re-checks" to `enforce` and Save. Expect: a dialog that says it can change the verdicts of closed cases. Press Cancel. Expect: no `PUT`; put the field back to `off`.
7. Type in one field without saving, then click "Analyzer scoring" in the side menu. Expect: "Discard unsaved changes?". Cancel keeps the text.
8. In "Reuse results for (hours)" set URL to 24, Save, reload. Expect: URL 24, the other three 0. Reset.
9. Keyboard only: Tab to a switch, a select and a Save button and use each. Expect: visible focus, every control named.
10. Switch to the dark and high-contrast themes, then narrow the window to 390 px. Expect: all text readable, no sideways scroll.
11. Sign in as the account without the role and open `/settings/analysis_options`. Expect: no settings; a direct `GET /api/settings/analysis/` answers 403.
12. In "Analysis volume" find "Keep uploads (days)". Expect: 30, "Default: 30", help text saying uploads are deleted for good and that 0 keeps them. Enter 3651, Save. Expect: "At most 3650." Enter 60, Save, reload. Expect: 60. Reset. Expect: 30. Do not leave a lower number: the next night deletes files.

## Report
step | PASS/FAIL | seen | screenshot
