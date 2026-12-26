# Judging what the extractor found: design

Date: 2026-12-26. Status: approved and built, 2026-12-26. Part 3 of the [IOC extraction design](2026-12-25-ioc-extraction-design.md), first item.

## Why

The new extractor cannot become the default until someone has counted, on real mail, how much of what it finds is
real. Its findings are saved but no screen shows them, and they are only saved once it already drives analysis.

## Goals

- An analyst sees, on a mail case, what was found, where, and why something was left out.
- An analyst marks a value "real" or "not real", and can change or clear the mark.
- Findings can be collected without changing what is analyzed.
- A command gives the counts that decide whether `new` becomes the default.

Not goals: a verdict on whether a value is harmful; sending a value to analysis from the page; marking web-submitted
indicator lists; a dashboard; counting values the extractor never found.

## What a mark means

**Is this a real value of this type?** A link to a legitimate site is real. A version number read as an address is not.
A rejected value marked real is a mistake by a rule. The page says so beside the buttons.

## Approaches to storing marks

| Approach | Trade-off | |
| --- | --- | --- |
| A column on each sighting | No new table, but sightings are rewritten on redo and QR reading, so marks are lost | No |
| A review table, one mark per value per mail | One new table; marks survive re-extraction | **Picked** |
| One mark per value across mails | Less clicking, but the same text can be real in one mail and noise in another | No |

## Record mode

`ioc.extractor` gets a third choice, set on the Settings page as today:

| Value | Drives analysis | Findings saved |
| --- | --- | --- |
| `old` (default) | old extractor | no |
| `record` | old extractor | yes |
| `new` | new extractor | yes |

In `record`, the case has exactly the artifacts `old` would give it: nothing is added or removed. A failure of the new
extractor is logged and changes nothing. It costs the extractor's time in the worker, at most 10 seconds a mail. Only
mail that arrives while the setting is on has findings.

## Data

`Review` in `ioc_extract`: `indicator`, `mail`, `real` (boolean), `reviewer` (kept empty if the account is deleted),
`updated_at`. Unique on indicator and mail. A review is deleted with its mail. The monthly cleanup no longer removes
an indicator that has a review, so a value a later rule drops keeps its mark. As for the other two tables, rolling back
means emptying it first.

## API

- `GET /api/investigations/<case>/findings/`: one row per value of the case's mail: id, type, value, places, decision,
  reason, `real` (true, false or null). A value seen in several places takes the strongest decision: analyze, then
  record, then rejected; the reason is given for a rejected one. A case with no mail or no findings gives an empty list.
- `PUT /api/investigations/<case>/findings/<id>/` with `{"real": true | false | null}`; null clears. 404 for a value
  that is not in this case's mail.

Reading needs the investigator permission, marking the case editor one (CERT and Admin; a CISO only reads). The case
scope applies to both. A mark does not change the case, its verdict or its history.

## Page

The last section on the investigation page, so the mail preview is not pushed down; absent when there is nothing to
show. Each group shows 20 values until asked for the rest.

```
Found in this mail                                   6 of 18 judged
Is each a real value of its type? This is not about whether it is harmful.
  For analysis
    url       http://login.example.com/x    HTML link, QR code   [Real] [Not real]
    domain    example.com                   sender               [Real] [Not real]
  ▸ Recorded only (1)
    hostname  login.example.com             HTML link            [Real] [Not real]
  ▸ Rejected (3)
    md5       9e107d9d…   inside a URL      text                 [Real] [Not real]
```

"For analysis", not "analyzed": in `record` mode these were not necessarily sent. Values are plain text, never links.
Recorded-only and rejected ones are folded.

## The count

`python manage.py ioc_review_stats`, reading only: judged, real and not real, by type and by decision, split into
values the old extractor also finds and values only the new one finds; the same totals by place. The old extractor is
run on the stored mail, as `ioc_compare` does. It prints counts, never values. Marks on a value the current findings no
longer hold are left out.

## Tests

- `record`: the artifacts equal those of `old`, and findings are saved; an extractor error changes nothing.
- Marks survive a second save of the mail's findings and the cleanup.
- API: permissions and case scope for both calls, a value of another mail, clearing a mark.
- Command: the counts on a made-up set.
- Page: a component test, and a browser check file in `docs/testing/browser-checks/`.

## Left to the builder

Component split, the grouping's exact wording of places, the command's table layout.
