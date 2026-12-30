# Connector setup guides: browser check
Built in: `feat/connector-guides`   Date: 2026-12-24
Needs: an Admin account with `manage_settings`; the app at its normal URL, path `/settings/connectors`; at least one connector switched off (for example XSOAR) and one switched on and healthy (for example Cortex). Desktop first, then 390 px wide. Network panel open, filter on `connectors`.

## Steps
1. Open Settings, then Connectors. Expect: `GET /api/connectors/` answers 200 and every row has a non-empty `setup_guide`.
   PASS: all filled. FAIL: an empty string or a missing key.
2. Open a connector that is off. Expect: on the Overview tab, under the facts, a panel "Setup guide" already open with four headings: What it needs, Get it, Settings, Check it.
   PASS / FAIL: panel closed, missing, or a heading missing.
3. Read the open guide. Expect: lists drawn as bullets, commands in grey boxes, quoted values in a code font, warnings in bold.
   PASS: no `##`, `**` or backticks visible as text. FAIL: any of them showing, or two lines run together that should be separate.
4. Close the drawer and open a connector that is on and Healthy. Expect: the "Setup guide" panel is closed. Click it. Expect: it opens; click again, it closes.
5. With that guide open, switch to the Configuration tab and back. Expect: no error; the guide is closed again.
6. Open the guides of Cortex, TheHive, MISP and AI model one after another. Expect: each shows its own text, never the previous connector's.
7. (operator, changes data) On a connector that is on, save a wrong URL and press Test connection. Expect: status Unhealthy, and on reopening the drawer the guide is open. Undo: save the previous URL and test again.
8. Phone width (390 px). Expect: the grey command boxes scroll sideways inside themselves; the drawer and page do not.
9. Keyboard only: Tab reaches the "Setup guide" header, Enter opens and closes it, a command box takes focus and scrolls with the arrow keys. Focus ring visible.
10. Dark theme and high contrast: guide text and code boxes are readable.

## Report
step | PASS/FAIL | seen | screenshot
