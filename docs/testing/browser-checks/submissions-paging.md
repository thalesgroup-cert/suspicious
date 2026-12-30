# Submissions server-side paging: browser check
Built in: `feat/submissions-paging` (merged, a42bc8d6)   Date: 2026-12-24
Needs: an account that can open Submissions and has **more than 100 submissions of its own** (create them with the Submit page or ask the operator for a seeded account); the app at its normal URL, path `/submissions`; desktop window first, then 390 px wide. Open the browser network panel and filter on `submissions`.

## Steps
1. Open `/submissions`. Expect: the table shows 10 rows; the header chip says `<N> total` where N is the account's full count; there is no "Loaded 100 of N" chip. Network: one `GET /api/submissions/?mine=true&ordering=-created_at&page=1&page_size=10`.
   PASS: one request, 10 rows, N above 100.   FAIL: `page_size=100` in the request, or a "Loaded" chip.
2. Click next page. Expect: label `11–20 of N`; network shows `page=2&page_size=10`; the rows are different from page 1.
   PASS: new rows, `page=2`.   FAIL: same rows, or no new request.
3. Set rows per page to 50, then click next page until the last page. Expect: the last label ends with `of N` and the last row is the oldest submission. This proves rows past 100 are reachable.
   PASS: the last label is `<N-remainder+1>–N of N`.   FAIL: the pager stops at 100.
4. Open Filters, set Status to DONE. Expect: back on page 1; network adds `status=DONE`; every row shows DONE; the chip says `<M> match` and the pager count equals M.
   PASS / FAIL: any non-DONE row, or the pager count differs from the chip.
5. Add Type = MAIL and Result = SAFE. Expect: network has `type=MAIL&result=SAFE&status=DONE`; rows are all MAIL, SAFE, DONE.
6. Set From and To to the same day that has submissions. Expect: `from_date` and `to_date` in the request; only rows of that day. Then set a day with none. Expect: the empty state with a "Clear filters" button; no pager.
   Note the known limit: the day boundary follows the server's timezone, not the browser's.
7. Click Reset. Expect: all filters clear, page 1, `<N> total`.
8. Click the Date, ID, Status and Result headers. Expect: each toggles the sort arrow, the request carries `ordering=...`, and the rows reorder across the whole list (page 1 of an ID sort starts with the highest ID). Artifact and Type headers are plain text with no sort arrow and no click effect. With Filters open, the Sort box follows the header: "ID (high → low)" after an ID click, empty while sorted by Status or Result.
   PASS: four sortable headers, two plain.   FAIL: Artifact or Type shows an arrow.
9. Type a word from a known submission into search. Expect: one request per pause in typing, chip `<K> match`, page 1.
10. Deep link: open `/submissions?open=<id of a submission that is NOT on page 1>`. Expect: the drawer opens with that submission's artifact, verdict and status filled in; Previous and Next are disabled; the page behind stays on page 1. Close it with Escape: focus returns to the page.
    PASS: drawer filled.   FAIL: "Select a row." message.
11. In that drawer, if the case is challengeable, open More actions, then Challenge. Expect: the dialog offers only the verdict the case does not already have. Cancel without sending.
12. Page that disappears: filter Status = IN_PROGRESS while at least 11 cases are in progress, go to page 2, then (operator) let enough finish that page 2 no longer exists. Expect: within one poll (10 s) the page returns to page 1 with no error banner.
    FAIL: "Failed to load submissions."
13. Phone width (390 px): repeat steps 1, 2 and 4. Expect: the stacked list with ID link and verdict, the pager wraps and is centred, the filters sit behind the Filters button.
14. Keyboard only: Tab to Filters, open with Enter, change Status with the arrow keys and Enter. Expect: focus never leaves the controls; the new list loads without moving focus.
15. Repeat step 4 in the dark theme and in high contrast. Expect: the chip, table text and pager are readable; the focus ring is visible.

## Report
step | PASS/FAIL | seen | screenshot
