# Limits on mail header size

Status: draft, waiting for approval. 2026-12-26.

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

`oversized_headers(raw: bytes) -> bool`, true when either:

- one header value is longer than **16 KB**, or
- the header values longer than 2 KB add up to more than **64 KB**.

It walks every part, and every attached `.eml` or `message/rfc822`, to a depth of 5; a mail nested deeper is refused.
It parses with the default `email.message_from_bytes` (compat32) and reads `raw_items()` only. A parser error counts
as refused.

Basis: in 1,700 mails of the public corpora, the longest header is under 10 KB and the headers of one mail total at
most 26 KB. The limits are constants, not settings.

## Where it runs

| Intake | Before |
| --- | --- |
| Email feeder, the reporter's mail | the first parse of the fetched bytes |
| Email feeder, the attached mail | the parse of the attached `.eml`, and of a converted `.msg` |
| Web upload | the parse of the uploaded file |
| AI model mailbox sync | the parse of each fetched mail (the mail is skipped and counted) |

The feeder is a separate package, so it holds its own copy of the function, with the same tests.

## What a refused mail becomes

The intake does not parse it. It builds a small stand-in mail: From and Subject taken with the basic parser and cut to
500 characters, a fixed body saying the mail was not analyzed, and the original attached as an opaque
`original-mail.bin`. The stand-in goes through the normal road, so the case, the storage and the reply need no second
path. An out-of-band marker (not a mail header, which a sender could set) makes case creation:

- start no analyzer,
- set the result to `Failure`,
- add the reason "Not analyzed: the mail's headers are too large. Check the original by hand."

For the feeder, when the reporter's own mail is over the limit, the reporter is the From address read by the basic
parser and the whole mail is the original.

## Safety net

The Celery tasks that read mail get a soft time limit of 10 minutes and a hard one of 11. It is generous on purpose:
it only stops a task that would otherwise hold a worker slot for good.

## Tests

- Function: each limit at the boundary, a long header in a nested attached mail, depth, parser error.
- Each intake: a made-up oversized mail gives a `Failure` case with no analyzer job, within a few seconds.
- A normal mail is handled as before.

## Left to the builder

How the marker travels from the feeder to the backend through object storage, and the exact stand-in wording.
