# Limits on mail header size

Status: approved and built, 2026-12-26.

## Intent

Every mail that reaches the platform is handled in bounded time. A mail whose headers are beyond normal size is not
read by the analysis code: it becomes a case that tells the analyst to check it by hand.

## Goals

- One check, run before any full parse, that uses only the standard library's basic parser.
- A refused mail is visible: it has a case, the original file is kept, and the reporter gets the "Failure" reply.
- A refused mail is never Safe.

## Not goals

- No cutting, rewriting or hiding of any header.
- No own MIME reader.
- No change to how accepted mails are parsed or scored.

## Approaches

| Approach | Trade-off | |
| --- | --- | --- |
| Refuse before parsing, on header size | Predictable, nothing hidden. A legitimate mail with a very large header is refused | **Picked** |
| Stop parsing after a set time | Also covers unknown slow inputs, but depends on load, and mail is parsed in many places | Only as a safety net |
| Cut long headers and continue | Tried; it can hide attachments | No |

## The check

`oversized_headers(raw: bytes) -> bool`, true when any of:

- one header value is longer than **16 KB**,
- the header values longer than 2 KB add up to more than **64 KB**,
- all header values add up to more than **128 KB**, or
- the address headers (From, Sender, Reply-To, To, Cc, Bcc and their Resent forms) add up to more than **32 KB**.

The totals cover the mail and every mail inside it. It walks every part, and every attached `.eml` or `message/*`,
encoded or not, to a depth of 5; a mail nested deeper is refused.
It parses with the default `email.message_from_bytes` (compat32) and reads `raw_items()` only. A parser error counts
as refused.

Basis: in 1,700 mails of the public corpora, the longest header is under 10 KB and the headers of one mail total at
most 26 KB. The limits are constants, not settings. The slowest accepted header sets measured take about 1 second in the
full parser. A list of more than a few hundred recipients is refused.

## Where it runs

| Intake | Before |
| --- | --- |
| Email feeder, the fetched mail | the first parse of the fetched bytes |
| Email feeder, the attached mail | the parse of the attached `.eml`, and of a converted `.msg` |
| Web upload | the parse of the uploaded file |
| AI model mailbox sync | the parse of each fetched mail (the mail is skipped and counted) |

In the feeder, an attached mail over the limits is replaced by its stand-in and the rest of the report is handled as
usual. The attached mails of one report may together use four times the limits of one mail; the ones past that are
replaced too. A report whose own headers are over the limits is wrapped whole.

The feeder is a separate package, so it holds its own copy of the function, with the same tests.

## What a refused mail becomes

The intake does not parse it. It builds a small stand-in mail: From and Subject taken with the basic parser and cut to
500 characters, a fixed body saying the mail was not analyzed, and the original attached as an opaque
`original-mail.bin`. The stand-in goes through the normal road, so the case, the storage and the reply need no second
path. For a reporter's own mail in the feeder, the stand-in is wrapped as an attached mail of that reporter.

The backend knows a stand-in by its `original-mail.bin` being over the limits itself, so nothing has to be carried
through object storage and a mail that only copies the name is analyzed as usual. Case creation then:

- starts no analyzer and marks the AI vote missing,
- finalises the case as `Failure`, whatever a report shared with another case or an allow or deny list would give,
- sets the description "Not analyzed: the mail's headers are too large. Check the original by hand.",
- and that description keeps the redo button and the AI recovery sweep away from the case.

For an Outlook `.msg`, the stored header block and address fields are checked before conversion, for the message and
the messages inside it, with the repeated lines of an address header joined. Over the limits, the header block found is the `original-mail.bin` and the file is kept beside it as `original.msg`.

## Safety net

Every Celery task is already stopped after 10 minutes (`suspicious/celery.py`); nothing is added.

## Tests

- Function: each limit at the boundary, a long header in a nested attached mail, depth, parser error.
- Each intake: a made-up oversized mail gives a `Failure` case with no analyzer job, within a few seconds.
- A normal mail is handled as before.
