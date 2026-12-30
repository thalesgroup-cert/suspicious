# Campaign page: browser check
Built in: `feat/campaign-page`   Date: 2026-12-24
Needs: an account with `view_stats` and `investigate`; a campaign created by detection (`ai_model` on, four near-identical made-up mails: the newest needs three similar Dangerous ones already stored). Changes data: submits test mails.

## Steps
1. Open Campaigns. Expect: the detected campaign's name is a link; a group without a record is plain text.
2. Follow the link. Expect: title, reference, mail and dangerous counts, join dates, "Updated" with a time, one row per mail, newest first.
3. Submit one more near-identical mail and wait without reloading. Expect: within 30 seconds of its joining the campaign (after its analysis ends), a new first row.
4. Press a case number. Expect: the investigation drawer for that case, with a campaign line whose reference links back to the page.
5. Open `/campaigns/000000-zzzzz`. Expect: "Campaign not found."
6. Sign in as a CISO with a limited scope and open the page. Expect: only mails in scope, and a line saying how many are outside it.
7. Narrow the window to 390 px wide. Expect: one card per mail, nothing scrolls sideways.
8. With TheHive connected, press "Open in TheHive". Expect: the campaign's alert in a new tab. Without TheHive the link is absent.

8b. (operator) Delete one of the submitted test cases in the admin, wait 2 minutes (the list is cached), reload Campaigns. Expect: that mail is no longer counted in the list, the charts or the map.

9. As a reporter without statistics access, open an own case that is in a campaign. Expect: the campaign reference is plain text.

## Report
step | PASS/FAIL | seen | screenshot
