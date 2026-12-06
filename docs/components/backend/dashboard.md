# dashboard

KPI metrics.


## Reassessment block

`GET /api/dashboard/summary/` also returns `reassessment`, for the cases of the month in the chosen scope: what the
re-analysis of finalised cases (living verdict, see `case_handler.md`) found.

| Field | Meaning |
|---|---|
| `rechecked` | cases with at least one finished re-analysis |
| `would_change` | of those, cases where it found another verdict; in `log` mode nothing is applied |
| `escalated` | cases whose verdict was raised and applied (`enforce` mode) |
| `recent` | up to 10 raised cases, newest first: `case_id`, `at`, `previous`, `now` |

The UI shows the panel only once a case of the period was looked at again. The case detail
(`GET /api/investigations/<id>/`) carries `verdict_history`: every verdict the case has had, oldest first
(`at`, `reason`, `classification`, `score`, `confidence`, `previous`); it is empty until a second verdict exists.
