# MISP lookup block for workflows

## Intent

Ask our own MISP whether someone else has already flagged a link, domain, address or file in a mail. Second of three detection blocks. It runs only in workflows, so no live verdict changes.

## Goals

- A check, `connector.misp` ("Known in MISP"), in the workflow editor. It is not in the starter workflow.
- One request per mail to the primary MISP instance of the MISP connector, with all the values at once.
- Asked: links, domains, IP addresses and file hashes of the mail, attachment hashes included. Not asked: company domains and allow-listed values.
- A hit counts only when it did not come from Suspicious: attributes of events named `Email Analysis - Case <n>` or `MalSpam cases - <month> <year>` are ignored.
- Only attributes marked for detection (`to_ids`) count, and MISP's warninglists are applied, so common benign values do not hit.
- A hit not updated for more than a year is worth half the points.

## Non-goals

- No change to live verdicts, to what is pushed to MISP, or to the starter workflow.
- Past Suspicious cases as hits (rejected: a wrong verdict would confirm itself). It could be a separate output later.
- A local copy of MISP's indicators, the secondary instance, pulling or configuring feeds.
- Searching for email addresses or subjects.

## Answers

| Situation | Answer for the item |
|---|---|
| Hit from another source | done, with points and the MISP event numbers |
| No such hit | no data (never a point towards Safe) |
| MISP unreachable, refuses or takes more than 10 s | failed |
| The answer was cut at the result limit and holds no counting hit | failed |
| MISP connector off or not configured | skipped |
| Nothing to ask about | nothing |

Event names, comments and tags from MISP are not copied into results: partner data may carry sharing restrictions.

## What it relies on

The block finds something only when the MISP instance holds events from elsewhere (feeds, partners, analysts). Whether production does is not confirmed. Read a public feed's terms before pulling it.

## Approaches

| Approach | Gives | Costs |
|---|---|---|
| 1. Ask MISP when the check runs (chosen) | Current answers, smallest build, stored with the run | The first check that calls out; a replay sends one request per case |
| 2. Local copy of indicators | No call at run time, fast replays | A table, a sync job, stale answers |
| 3. Cortex MISP analyzer | No code | Changes live verdicts; own events may count |

Chosen by the user: 1, after choosing that only hits that did not come from Suspicious count.

## Parts

The check and its lookup in `workflows/`, the module note that says checks never call out, `docs/components/backend/workflows.md`, the changelog and a browser check.

## Left to the builder

Point values, the result limit, and the wording of facts.
