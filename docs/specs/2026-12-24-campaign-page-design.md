# Campaign detail page

## Intent

One page per campaign that shows its mails and stays current while new ones join, so an analyst does not have to keep refreshing the Campaigns page.

## Goals

- A page at `/campaigns/:ref` for every campaign recorded in the database (`Campaign`, `CampaignMember`).
- Header: title, reference, mail count, dangerous count, first and last join date, TheHive alert link when there is one.
- One row per member case, newest join first: joined, case number, subject, verdict, status.
- Refreshes every 30 seconds while the tab is visible, and says when it was last updated.
- The campaign name in the Campaigns table, and the campaign line on a case, link to the page.

## Non-goals

- Pages for groups that exist only in the message store (no database record). Their table rows stay as they are.
- Live refresh of the main Campaigns page: its map reads a lot of data, so it keeps the Refresh button.
- Editing, merging or closing campaigns, charts or a map on the new page, push or websockets.
- Reporter names.

## Access

- `view_stats`, as for the campaign statistics.
- Member rows go through `scoped_case_queryset`, as the investigation list does: a scoped user sees only the cases in their scope. The header counts and the campaign title (taken from a member's subject) are organisation-wide, as the statistics page's sample subjects are, and the page says how many mails are outside the user's scope.
- Case numbers link to the case only for users with `investigate`.

## Approaches

| Approach | Gives | Costs |
|---|---|---|
| A. Database record (chosen) | Every member with its current verdict and status | Store-only groups get no page |
| B. Message store | A page for every table row | No live case state; two groups can share a name |
| C. Both | Full coverage | Two kinds of page to build and maintain |

Chosen by the user: A. A page that is watched live needs current case state, which only the database has.

## Parts

- `GET /api/campaigns/<ref>/`: header facts and member rows, 404 for an unknown reference. Member rows are capped at 500, with the total shown.
- `GET /api/campaigns/summary/`: each row gains `ref`, the campaign reference when a record exists, else `null`. A store group tagged by detection is named by its reference.
- Frontend: a new page and route, the two links, and a browser check in `docs/testing/browser-checks/`.

## Left to the builder

Component layout inside the existing theme, the phone layout (cards, as the campaigns table does), and the wording of the empty and error states.
