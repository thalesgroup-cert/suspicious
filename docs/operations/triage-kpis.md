# Triage speed and workload

The dashboard's **Triage** row shows how fast and how hands-free triage was in the month and scope on screen, next to last
month's median. It is computed live from the cases (nothing is stored beyond the existing dashboard snapshots), over the cases
created in the month, in the selected scope.

| Panel | What it measures | Notes |
|---|---|---|
| **Time to verdict** | Median of case creation to the first time the case was finalised, plus the 90th percentile ("9 in 10 within ...") | Finished cases whose analysis did not fail. A redo of the analysis does not restart the clock |
| **Time to report** | Median of the mail's own `Date` header to the case creation | Mail cases only, between 0 and 30 days. The header is the sender's clock and a forwarded old mail is dropped by the 30-day cap, so read it as an indication |
| **Handled without an analyst** | Share of finished cases that no analyst saved a verdict on and no reporter challenged | "Analyst saved a verdict" is the case's `last_update_by`, set by a verdict edit. It says nothing about whether an analyst *looked* at the case: opening or commenting does not count |
| **Challenged by reporters** | Share of finished cases the reporter challenged | Includes automatic hypercare challenges if that connector is on |
| **Campaigns** | Campaigns with at least one case of the month, the month's cases they hold, and the largest | A campaign that started earlier counts for the cases of this month only |

All durations are medians so a few stuck cases do not move them; the 90th percentile shows the tail.

## What it is for

- Time to verdict and the share handled without an analyst are the baseline to measure before enabling any auto-close: you
  cannot judge an automatic decision without knowing the manual error and challenge rate first.
- Time to report is the dwell time: how long a mail sat in an inbox before someone reported it.

## Limits

- Nothing here is per person: no reporter or analyst is scored. Per-reporter accuracy is a different feature with a privacy
  review of its own.
- Months before this release show no verdict time for cases finalised before `finalized_at` existed (they are left out, not
  counted as zero).
- Exercises (phishing simulations) are counted like real reports until the exercise tag is merged; then they can be split.
