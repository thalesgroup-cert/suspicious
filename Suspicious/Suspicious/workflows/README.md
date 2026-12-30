# workflows

A graph of checks and decisions that reads a mail and gives a verdict, run in compare mode beside today's analysis.
It writes only the `workflows_*` tables.

Documentation: [docs/components/backend/workflows.md](../../../docs/components/backend/workflows.md).

| File | Holds |
|---|---|
| `graph.py` | Definition shape, validation, which block runs next |
| `material.py` | What the checks read, from a case or a mail file |
| `checks.py` | The check blocks |
| `wording.py` | What a mail asks for: the English and French patterns |
| `facts.py` | Facts, points and group caps |
| `scoring.py` | The verdict table |
| `runner.py` | One walk through a workflow |
| `compare.py` | Compare mode: start, run, sweep |
| `editing.py` | Drafts, publishing, choosing the running workflow (API in `api/views/workflows.py`) |
| `measure.py` | Counts on labelled mails (`manage.py workflow_compare`) |
| `starter/` | The shipped mail workflow |

## Steps of the starter mail workflow

`lists` runs first; a deny list hit goes straight to the end. Otherwise every check below up to `attachments` runs,
then `reputation`.

| Step | Check | What it looks at | Required |
|---|---|---|---|
| `lists` | `base.lists` | Deny list, and whether the sender is proven | yes |
| `deny_listed` | decision | On a deny list? | |
| `origin` | `base.origin` | Where the mail comes from: the company, a spoof of it, or outside | yes |
| `seen_before` | `base.seen_before` | Earlier reported mails of the same sender; a count, no points | no |
| `headers` | `base.headers` | Authentication results and header oddities | yes |
| `conversation` | `base.conversation` | Whether the sender fits the quoted conversation and the text | yes |
| `links` | `base.links` | Each link's address, shorteners included; no page is fetched | yes |
| `link_text` | `base.link_text` | Links that show one address and go to another; QR codes | yes |
| `content` | `base.content` | Forms, scripts, hidden text, text for an AI, picture-only bodies | yes |
| `wording` | `base.wording` | Requests for payment or sign-in, urgent wording | yes |
| `domains` | `base.domains` | The sender's and other domains against the company's | yes |
| `attachments` | `base.attachments` | Each attachment; nothing is executed | yes |
| `reputation` | `connector.reputation` | Stored analyzer reports of the case's observables | no |
