# No analysis engine notice: browser check
Built in: `feat/compose-profiles`   Date: 2026-12-24
Needs: an Admin account with `manage_settings` and an account without it; `/settings/connectors`. Changes data: note which analysis connectors are enabled (Cortex, AI model and any other engine) and put them back.

## Steps
1. With at least one analysis engine enabled, open Home, then Submit. Expect: no yellow notice on either, and no empty gap under the Home header.
2. Disable every analysis engine in Connectors, then open Home and Submit without reloading the app. Expect: on both, "No analysis engine is enabled, so submissions are not analysed."
   PASS: notice on both pages. FAIL: missing until a reload.
3. Press the Connectors link in the notice. Expect: `/settings/connectors`.
4. Sign in as the account without `manage_settings`, open Home and Submit. Expect: no notice.
5. Narrow the window to 390 px wide. Expect: the notice wraps, nothing scrolls sideways.
6. Re-enable the engines. Expect: the notice is gone from both pages.

## Report
step | PASS/FAIL | seen | screenshot
