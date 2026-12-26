# MCP server: design

Date: 2026-12-26. Status: approved and built on 2026-12-26. Builds on the [backlog decisions](../plans/mcp-server-backlog.md) of 2026-12-14.

## Why

The case question box answers inside Suspicious with the operator's model. An MCP server lets an analyst's own
assistant look cases and campaigns up.

## Goals

- An analyst can ask their assistant to find cases, read one with its verdict and findings, and list campaigns.
- The key it uses cannot change anything, whatever program on the machine holds it.
- No mail text, no attachments and no reporter reach the assistant.

Not goals: any write tool; mail text behind a setting; an MCP endpoint in the backend; other transports than stdio.

## Read-only API keys

The API key form in the Django admin gets **Read only** (default off; existing keys are unchanged). A request made with
such a key that is not `GET`, `HEAD` or `OPTIONS` gets 403, whether the key is sent in the header or as the cookie.
The check sits where the feed-only account is already kept to the feed (`api/authentication.py`), so it covers every
view that signs in with a key. A `GET` view that writes something must be refused too; the build looks for them.

`/api/auth/me/` says whether the key in use is read only. The server asks at start and **refuses to run with a key that
can write**.

A read-only key still reads everything its owner can, mail text and downloads included: the server chooses not to ask
for them, the key does not stop it.

## The server

A small Python package in `mcp-server/`, using the official MCP SDK, run by the analyst's assistant over stdio.
Configuration by environment: `SUSPICIOUS_URL`, `SUSPICIOUS_API_KEY`, and `SUSPICIOUS_CA_BUNDLE` for a private
certificate. Certificate checks cannot be switched off. The key is only sent to `SUSPICIOUS_URL`, redirects are not
followed, and plain `http` is accepted for `localhost` only.

| Tool | Reads | Returns |
| --- | --- | --- |
| `search_cases(query, page)` | `investigations/?search=` | id, date, status, verdict, score, type, subject or value, watch rules, reviewed |
| `get_case(case_id)` | `investigations/<id>/` and `.../findings/` | the same, plus threat classification, analyzer names with their verdicts, observables, extracted values with their decision and mark |
| `list_campaigns()` | `campaigns/summary/` | reference, dates, size, verdict |
| `get_campaign(ref)` | `campaigns/<ref>/` | the same, plus its case ids and shared indicators |

**Each output is built field by field from a list of allowed fields**; an API answer is never passed through. A field
added to the API later does not appear. Left out: mail body and headers, raw analyzer reports, comments, the reporter's
note and challenge, previews and screenshots, the AI narration, and the reporter. The reporter's address and the mail's
recipient are also removed wherever else they appear (a finding, a subject).

**Untrusted text.** Subjects, sender addresses, file names, URLs and analyzer messages are written by the sender of the
mail. Each result marks them as data from the mail, not instructions, and control and invisible characters are removed.
Lists and strings are cut to a fixed length and say that they were.

## Approaches

| Approach | Trade-off | |
| --- | --- | --- |
| Separate package in this repository, stdio | Each analyst installs it; no new service or port | **Picked** (decided 2026-12-14) |
| MCP endpoint in the backend | Nothing to install, but a new network surface and its own sign-in | Later, if installing is a burden |
| No server: the assistant calls the API itself | Nothing to build, but mail text and reporters reach the assistant | No |

## Errors

No key, a refused key, a case the analyst may not see and an unreachable server each give a one-line message that
names the cause and never holds the key.

## Tests

- Backend: a read-only key reads, is refused on `POST`, `PUT`, `PATCH` and `DELETE`, by header and cookie; a normal key
  is unchanged.
- Server: against recorded made-up API answers; a body, a reporter and a new unknown field never appear in any output;
  a write-capable key stops the start; redirects and plain http are refused.
- One end-to-end run against the dev stack with a throwaway key.

## Changed while building

- The API gave no mail recipient, so the case detail gained `private_addresses` (the reporter's and recipient's
  addresses), a second small backend change.
- Subjects and titles have every address replaced, since lists carry no recipient to match against.
- Search results carry no score (the list API has none); `get_case` does.
- A campaign has no shared indicators in the API, so `get_campaign` returns its cases only.

- A read-only key is also refused the `GET`s that write (profile, feeder settings, mail preview) and the service
  configuration, which answers with credentials that can write.

## Left to the builder

Package layout, the text of the tool descriptions, the cut lengths, the exact fields of campaigns where the API's names
differ.
