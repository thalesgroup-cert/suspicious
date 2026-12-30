# Analysis workflows (`workflows`)

A workflow is a graph of checks and decisions that reads one message and gives a verdict. Suspicious ships one, the
starter mail workflow (`workflows/starter/mail.json`). It can only run in **compare mode**, beside today's analysis.
It does not decide anything yet. Copies of it can be edited through the API (see "Editing workflows") or on the
Workflows page (see "The editor page").

## What compare mode does

- When a mail case is finalised, a Celery task runs the workflow on it.
- It stores the workflow's verdict, its steps and today's verdict of that moment in the `workflows_*` tables.
- An analyst reads both on the investigation page.

## What it does not do

- It does not change the case, its verdict, its score or any notification.
- It starts no analyzer and no connector job. It sends nothing to a third party.
- It reads the stored mail, the case's observables, the lists and the analyzer reports already stored.
- It does not query the company directory, so the directory facts of [mail consistency](../../operations/mail-consistency.md)
  never fire here.
- It does not use the AI verdict.
- It runs for mail cases only, not for IOC or file cases.
- A re-check of an already finalised case starts no new run.

The connectors whose code the checks reuse (`url_evidence`, `mail_consistency`, `attachment_checks`, `mail_signals`,
`domain_intel`) do not need to be enabled, and their connector settings are not read.

The tables hold no mail body, header block or attachment content, no words of the subject or the sender's name, and no
attachment name. They hold the labels of domains and addresses, of links as their host and the first segment of their
path, up to 100 characters, with "/..." when there is more (no later segment, ";" parameter, query, fragment, user name or
port; a first segment that holds an "@" or a run of over 32 letters, digits, "_", "=" or "-" is shown as "..."),
attachments as "attachment 1", "attachment 2", and fact notes that name domains and hosts. Attachment notes are fixed
sentences per finding: they do not quote the extension or the declared type. A server name from an
Authentication-Results header is kept only when it is one of the trusted servers. A case's runs are deleted with the
case.

## Switching it on

The default is `off`. Set it in `settings.json`:

```json
"workflows": {"mode": {"mail": "compare"}}
```

or add a runtime config entry with key `workflows.mode.mail` and value `compare` (Django admin, no restart: saving or
deleting the entry takes effect at once; the admin's bulk delete action, or a change made straight in the database, can
take up to a minute). Any other value counts as `off` and logs a warning. The Celery worker and beat must run.

- The beat task `workflows.tasks.sweep_runs` runs every 5 minutes. It queues again a run nobody is working on, after
  10 minutes, up to 3 attempts. A run no worker picks up, the first time or again, fails after one hour.
- A run that reaches the task's soft time limit (300 seconds) is queued again at once by the worker that ran it, not
  after 10 minutes; its one-hour "never picked up" clock starts again, and on its third attempt it fails with "ran out
  of time". A worker killed outright (hard limit, lost process) leaves the run to the sweep and its 10 minutes.
- Switching the mode off fails the waiting runs. Stored results stay.
- Runs are kept `workflows.retention_days` days (default 180), then deleted with their steps by the beat task
  `workflows.tasks.delete_old_runs` (first of each month, 00:30, 1,000 runs per query). A waiting or running run is
  never deleted. `0`, or a value that is not a whole number over 0, keeps every run. See [CONFIG.md](../../../CONFIG.md).

## The starter workflow

Allow and deny lists come first. A deny-listed host ends the run at once: the other checks are not run. Otherwise the
other base checks run, then the reputation check.

The deny check reads only the hosts of links, domains and addresses, not IP, hash or file observables. A host, or a
parent of it, is denied when it is on the domain deny list, on the campaign domain list or denied by Watcher.

| Check | Reads | Required |
|---|---|---|
| `base.lists` | Deny list, and whether the sender is proven | yes |
| `base.origin` | The From domain against the company's domains, and the DMARC result of a trusted server | yes |
| `base.seen_before` | How many earlier mail cases have the same sender address | no |
| `base.headers` | Authentication results and header oddities | yes |
| `base.conversation` | Whether the sender fits the quoted conversation and the text | yes |
| `base.links` | Each link's address, no page is fetched | yes |
| `base.link_text` | Links of the HTML that show one address and go to another, and QR codes | yes |
| `base.content` | What the HTML and the text do and hide | yes |
| `base.wording` | What the mail asks for | yes |
| `base.domains` | The sender's domain and other domains, against the company's domains | yes |
| `base.attachments` | Each attachment, nothing is executed | yes |
| `base.yara` | YARA rules on attachments, files inside archives and the bodies ([below](#yara-rules-check)) | no |
| `connector.reputation` | Stored analyzer reports of the case's observables | no |
| `connector.misp` | Whether another source flagged a value of the mail in MISP ([below](#known-in-misp-check)) | no |

A check leaves by `done`, `no_data` or `failed`. A required check is **not answered** when it failed, was skipped or had
no data for any of its results. This can only turn a result that would be Safe or "nothing found" into "not checked".

Whatever a workflow marks required, the base checks other than earlier mails of the sender (lists, origin, headers,
conversation, links, shown address, content, wording, domains, attachments) count as required for Safe: a run that left
one out, or in which one was not answered, is at most Inconclusive (`not-checked`). A workflow with no check gives
Inconclusive with confidence 0. This is enforced when the run is scored, not by the starter file.

At most 20 links and 20 domains are checked, those with the most points first; only the first 200 of each are ranked.
The others are counted and shown. From a mail file, at most 1000 distinct links are read and the rest only counted. The
reputation check is not limited: it reads every stored observable of the case. A mail over 40 MB is not read. A run has 240 seconds; checks not started by then fail.

The mail parser's cost grows with the square of a header's length, so the checks read headers up to a cap:

- 8,000 characters of a header value;
- 40,000 characters of an address header (From, Sender, Reply-To, To, Cc, Bcc, Resent-*) written as a plain list:
  entries of at most 256 characters, each `name <address>` or a bare address, joined by commas. That keeps whole a To of
  500 recipients written `"Lastname, Firstname" <firstname.lastname@company>` (about 38,500 characters, read in under
  0.1 s); the worst plain list, 40,000 characters of tiny addresses, parses in about 0.5 s. Any other address header over
  1,000 characters (runs of dots, quotes, commas or backslashes, a long comment or group) is cut to 1,000, because the
  parser's cost on such values grows with the square of their length (16,000 dots 1.6 s, 16,000 quotes 3 s);
- the headers after the message's own block (parts and attached mails): 1,000 characters of a `Content-*` header,
  4,000 of a `Content-Type` or `Content-Disposition` (a long RFC 2231 file name), and 128,000 for all the `Content-*`
  headers, where a header over 1,000 characters counts its length times its length divided by 1,000 (a 4,000-character
  header counts 16,000); 1,000,000 characters for all the part headers. Past these, part headers are read empty. The
  other headers of a part, such as those of a forwarded mail, are not read;
- a header block over 64,000 bytes keeps only the headers the checks need, wherever they sit (From, Sender, Reply-To, To,
  Cc, Subject, Date, Message-ID, In-Reply-To, References, MIME-Version, Content-Type, Content-Transfer-Encoding,
  Content-Disposition, Content-ID, Content-Description, Authentication-Results, Received-SPF, ARC-Authentication-Results,
  DKIM-Signature, Return-Path, X-Originating-IP, List-Id, Auto-Submitted, List-Unsubscribe, Precedence), each cut to
  8,000 bytes: the first of each name and the first two of From, Sender and Reply-To always, the others while the block
  stays under 64,000 bytes; the rest is taken as filler. Received headers are not kept, so such a block shows no hop.
  Such a block is also a fact of the headers check (3 points, see below).

Each HTML or plain body part is cut to 2,000,000 characters before any check reads it: the sender and conversation
check shares its code with the live analysis and reads a body whole (17 MB of links took it 165 s; cut, the whole run
takes a few seconds).

When a header or a body part was cut, every check that reads the message adds a failed result ("a header or a body
part was too long and was cut") and the sender is not proven, so the run is at most Inconclusive. A cut part keeps
its headers, so a named text part is still read as an attachment. `workflow_compare` counts these mails, cut header or
cut body part, under the key `with_cut_headers` (the name is kept for existing readers).

## Inside archives check

`base.unpack` opens the attached zip, gzip and tar files in memory. It is not in the starter workflow: add it in the editor. Nothing is written to disk, executed, stored or sent to an analyzer, and no verdict outside compare mode changes.

| Output | Meaning |
|---|---|
| `files`, `links` | Inner files, and distinct links found in them |
| `executable` | An inner file is a program or a script |
| `nested` | There is an archive inside the archive |
| `not_opened` | Something stayed shut: a password, 7z, rar, AES, bzip2 or LZMA, a limit, or a damaged file |
| `deny_listed` | A link inside is on the deny list |
| `points` | Inner files get the attachment findings; the ones `base.attachments` already raised count once |

One answer per archive, under the same item as `base.attachments` (`attachment 2`). When something stayed shut the check also answers **failed**, so a required block never lets the run be Safe. Password-protected zips are tried with up to 20 words from the body (ZipCrypto only). Limits: depth 3, 200 files per attachment, 50 MB unpacked and 20 seconds per mail, 10 MB per inner file. Office documents are not unpacked; a zip that holds anything a document would not is. A member that stays shut is still judged by its name. Payloads hidden as an ordinary document part (an embedded object, an image) are not seen. No inner file name appears in a result.

## Known in MISP check

`connector.misp` asks the primary MISP instance of the connector page about the mail's links (each with its host, also without `www.` and in its ASCII form; parent domains are not asked), domains, IP addresses and file hashes, and the SHA-256, SHA-1 and MD5 of its attachments, in one search. It is not in the starter workflow: add it in the editor. It is the only check that calls out. It only reads.

Company domains and allow-listed values are not sent. Only attributes marked for detection (`to_ids`) count, and a warninglisted one does not. Events named `Email Analysis - Case <n>` or `MalSpam cases - <month> <year>` are Suspicious's own pushes and are ignored: renaming such an event in MISP makes it count.

| Answer | When |
|---|---|
| done | Another source flagged the value: 10 points, 5 when no matching attribute changed for a year. `hits` counts the events, and the detail gives up to five event numbers |
| no data | Not listed. It never counts toward Safe |
| failed | MISP unreachable, refusing or silent for 10 seconds, an answer that may be partial (1,000 attributes or more, or a row that cannot be judged), a value MISP would read as a search operator, so it is not sent (starting with `!` or `%`, or ending with `%`), or links and domains past the run's limit |
| skipped | The MISP connector is off or has no address or key |

Points are per item and the worst item of each kind is added, so a listed link and a listed attachment together give 20, enough for Dangerous. One old hit alone (5) is under the Suspicious threshold. Entries of MISP's own Allowedlist are removed by MISP: they are not seen, and on an instance that uses it a cut answer can look whole. No event name, comment or tag reaches a result. Every **Try** and every replayed case sends the values to MISP again.

## YARA rules check

`base.yara` scans the text and HTML bodies, each attachment, the files inside attached archives, and any other part of the mail (together, as `other parts`). Office files are not opened: a rule cannot see text inside a `.docx` or `.xlsx`, nor compressed macro code. It is not in the starter workflow: add it in the editor. It needs no Cortex.

Rules come from three places:

- the shipped file `workflows/yara/shipped.yar` (program named like a document, HTML smuggling, password form posting to a site, auto-run macro in old Office files). Turn it off with `workflows.yara.shipped_rules`.
- the rules written on the **YARA rules** page (`/workflows/yara`, linked from Workflows; permission `manage_workflows`). A rule is saved only if it compiles and, in a separate process, compiles within 2 seconds, scans a fixed sample without running past its time limit, and stays under 1 GB; at most 200 rules of 20 KB and 100 strings each. A rule that passes can still be slow on other input: a scan may then overrun its 5 seconds or use gigabytes of memory (short patterns of zero bytes on a padded file, for one), so keep patterns specific. **Try** runs the text in the editor alone on a past mail case you may analyse, and writes nothing. Every change keeps its author, date and text; the page shows the last 50 of a rule, and the history of a deleted rule stays in the database. A match shows as `web/<name>/<rule>`. Cortex does not get these rules.
- the `rules/` folder of `YARA_PATH`, which Cortex's YARA analyzer also reads, mounted read-only in the web and worker containers. `.yar`, `.yara` and `.yas` files in UTF-8; a changed file is read at the next run.

Each file is compiled on its own and cannot `include` another, so a rule cannot use one from another file. Linked folders are not followed, and are reported. A file that only includes, such as Cortex's `index.yar`, is passed over, and a file it includes that is not read is reported. Every rule file is read, also one commented out of an index. A scan gets two external variables, `filename` (lower case, empty for a body) and `extension`; a file that needs others does not load.

A matching rule gives `meta: points` (0 to 15, default 4), at most 15 per item. Outputs: `matches`, `points`. The detail names the rules (`folder/my.yar/my_rule`), never the matched text or an attachment's name.

The check answers **failed** when a rule file did not load or the folder is missing, a rule reached YARA's match limit, a scan ran out of time (5 seconds per item, 20 per mail), a file is over 10 MB, or a part of an archive stayed shut. It is skipped when there are no rules. No match adds nothing. Memory is bounded by time only: a rule set with many broad patterns can use gigabytes on a large file.

## Text pattern check

`base.regex` looks for a regular expression a person wrote in one part of the mail: `subject`, `sender` (the From
headers), `body` (the plain text and the visible text of the HTML), `headers` (the message's own header block) or `links`
(the addresses). Upper and lower case are treated as the same. It is not part of the starter workflow.

It leaves by `done` with `matched` true or false, for a decision to read; it adds no points and never quotes the mail. A
pattern is at most 200 characters, each text is searched up to 200,000 characters with a 1 second limit, and a bad or too
slow pattern fails the check. A block without a part or a pattern is a problem that stops publishing.

## Points

A check gives facts, and a fact has points. Facts of one group count up to the group's cap.

### Origin

`base.origin` answers `external`, `company`, `company_spoofed` or `unknown`. `company` needs a trusted server, its DMARC
pass and headers our gateway wrote; `company_spoofed` is a company From with a DMARC failure from a trusted server. Without
a trusted server, a company From is `unknown`. A company domain is the configured domain or a subdomain of it.

| Fact | Points | Group (cap) |
|---|---|---|
| `company_spoofed`: From is the company and DMARC failed | 9 | origin (15) |
| `company_reply_elsewhere`: From is the company, Reply-To is not | 4 | origin (15) |

### Earlier mails of the sender

`base.seen_before` counts the mail cases created before this one whose stored mail has the same sender address, and gives
`earlier_cases`. It gives no fact and no points, so it does not change the verdict. A mail with no stored sender has no
data; a mail file skips it. Earlier cases whose stored mail has no sender are not counted. The count says the address was reported before, not that it is safe or harmful.

### Shown address and QR codes

| Fact | Points | Group (cap) |
|---|---|---|
| `shown_address_differs`: a link shows one site and goes to another | 6 | shown_address (6) |
| `qr_code`: the stored mail was flagged as holding a QR code | 3 | qr_code (6) |

A shown name counts as an address when it ends in a public suffix, so `report.pdf` and `v2.0` do not. A shared host
such as `web.app` or `googleapis.com` shown alone counts too, unless the link goes to that host or to `www.` of it.

QR codes are not read from a mail file.

### Content

Group `content`, cap 12. When the mail has a password field, `form` is not counted as well.

| Fact | Points |
|---|---|
| `password_form`: a password field | 12 |
| `data_link`: a link or a form leads to a `data:` or `javascript:` address | 10 |
| `ai_directed_text`: text addressed to an AI that the reader does not see | 10 |
| `form`: a form | 6 |
| `active_content`: a script, a frame or an embedded object | 6 |
| `unicode_tags`: Unicode tag characters | 6 |
| `image_only`: pictures with almost no words | 4 |
| `invisible_characters`: many invisible characters | 3 |
| `plain_html_differ`: the plain text and the HTML say different things | 3 |
| `hidden_text`: text the reader does not see | 2 |
| `ai_directed_visible`: wording addressed to an AI in the text the reader sees | 2 |

A mail gets `ai_directed_text` or `ai_directed_visible`, never both. Ordinary sentences ("do not hesitate to report")
match the AI patterns, so visible wording weighs little. The reader sees the HTML, or the plain text when the mail has no
HTML: wording found only in the plain part of a mail that also has HTML counts as hidden. `hidden_text` does not count Outlook's conditional comments
(`<!--[if ...]>` to `<![endif]-->`). `image_only` means a picture and at most 5 words; in a script written without spaces
(Chinese, Japanese, Thai, Lao, Khmer, Burmese) each character counts as a word. The content flags stored at ingest
follow their own rules and are not changed by these.

### Headers

| Fact | Points | Group (cap) |
|---|---|---|
| DMARC failed, according to a trusted server | 6 | auth (6) |
| SPF or DKIM failed, according to a trusted server | 3 each | auth (6) |
| A failure no trusted server vouches for | 2 | auth (6) |
| More than one From header | 6 | header (8) |
| No Message-ID | 3 | header (8) |
| Subject says reply, no In-Reply-To or References | 3 | header (8) |
| Reply-To on another domain | 2 | header (8) |
| Date more than a day away from the first server | 2 | header (8) |
| Received headers out of order | 1 | header (8) |
| Header block over 64,000 bytes (padded) | 3 | header (8) |
| A word of the subject or sender name mixes alphabets | 6 | text (8) |
| Invisible characters in the subject or sender name | 5 | text (8) |

SPF and DKIM failures are not counted when DMARC passed. A trusted server is one named in
`scoring.trusted_authserv_ids`. When that list is set, results stamped by other servers are ignored. The setting must
be a JSON list of server names; any other value, a single string included, names no server (the Django admin refuses
to save one).

### Sender and conversation

| Fact | Points | Group (cap) |
|---|---|---|
| Sender domain imitates a domain of the quoted conversation: look-alike characters or one or two letters off / name contains the other / other extension | 12 / 8 / 3 | thread (15) |
| Reply-To domain imitates the sender or a participant, same three kinds | 10 / 6 / 3 | reply_to (12) |
| Earlier message pasted in, no thread headers: subject says reply / otherwise | 8 / 6 | history (10) |
| Addressed only to its own sender, carries a quoted conversation, and its first link is one that conversation never mentions | 10 | self_reply (12) |
| File name holds the password the text gives | 8 | attachment (12) |
| Attachment is, by content, another kind than the text says | 4 to 8 | attachment (12) |
| Named file is not attached | 5 | attachment (12) |
| Text says attached, nothing is attached, or only images are | 4 | attachment (12) |
| File name holds the recipient's name, outside sender | 3 | attachment (12) |

The pasted-message, own-sender and attachment facts of this table are not looked for in machine mail: mailing-list mail
(`List-Id`), calendar mail, attached messages, delivery reports and bounces, and auto-submitted mail. The two imitated-domain
facts still are.

### Links

| Fact | Points | Group (cap) |
|---|---|---|
| A domain-like name before the `@` | 12 | obfuscation (15) |
| A character that looks like a slash in the host | 12 | obfuscation (15) |
| IP address written as a number, hex or octal | 10 | obfuscation (15) |
| Bare IP address as host | 6 | host (12) |
| Dynamic DNS name | 6 | host (12) |
| Host anyone can register under | 4 | host (12) |
| A company or watched brand name on another host | 10 | brand (10) |
| An email address inside the link | 6 | target (6) |
| `shortened_link`: the link is made by a known shortener | 3 | shortener (6) |
| Any of the above in a URL hidden inside the link | the same, at most 12 | nested (12) |

A link also gets the look-alike points below for its host. A host of the company, or an allow-listed one, is not judged.

### Domains

| Fact | Points | Group (cap) |
|---|---|---|
| Company domain written with look-alike characters | 12 | lookalike (12) |
| Company domain one or two letters off | 10 | lookalike (12) |
| Name that contains a company domain, or the reverse | 6 | lookalike (12) |
| Company name on another extension | 3 | lookalike (12) |

The company's domains are the Watcher legitimate domains, plus those of `branding.contact_email`,
`email.smtp.username` and `email.content.global_domain`. With none, this check finds nothing.

### Wording

Read in the subject and the visible text, in English and French. Group `wording`, cap 6.

| Fact | Points |
|---|---|
| `asks_payment`: asks for a payment, a transfer or gift cards, or holds an IBAN | 3 |
| `asks_credentials`: asks to sign in, or for a password, an account check or an email confirmation | 3 |
| `urgent`: urgent wording | 2 |

Ordinary mail can match: invoices with bank details, sign-in and password-reset notices, "we reply within 24 hours".

### Code shared with ingest

The content and shown-address checks reuse code that also runs when a mail is ingested, and this work changed it:
the mail-text reader (`common/visible_text.py`, with its copy in the email feeder) and the link finder
(`mail_feeder/mail_utils/link_mismatch.py`). A change there changes the flags stored on new mails, whatever the workflow
mode is.

For an HTML mail with a `<head>` that is never closed, the text that the AI classifier and the email feeder read is not
the same as before: text after the `head` used to be left out and is now read. This is live even with workflows off.

### Attachments

Group `attachment_file`, cap 15 for each attachment.

| Fact | Points |
|---|---|
| Double extension | 15 |
| Right-to-left override in the name, executable, macro in a format that should have none | 12 |
| Content does not match the extension, archive with an executable, PDF that launches, padded name | 10 |
| Invisible characters in the name | 6 |
| Encrypted archive | 4 |
| Office macros | 3 |
| PDF with active content, mail or calendar carrier | 2 |

A type mismatch that the attachment checks rate as information only gives 0.

The points are a starting proposal. They have not been fitted on data.

## Verdict

The run's points are the facts about the message (headers, conversation, sender domain), plus, for links, domains and
attachments, the **worst single item** of each kind. Three hundred links weigh as much as the worst one.

Reputation sources give no points. They give each item a band, with the same rules as today's observable scoring.

A fact counts between 0 points and its group's cap. A check whose answer is not a list of results of the
expected types fails, with the fixed note "the check answered in a shape the runner cannot read".

The first matching row decides.

| # | Condition | Verdict | Score | Rule name |
|---|---|---|---|---|
| 1 | A host is deny-listed | Dangerous | 10 | `deny-listed` |
| 2 | The sources agree an item is dangerous | Dangerous | 8 to 10 | `item-dangerous` |
| 3 | 15 points or more | Dangerous | 8 to 10 | `points-dangerous` |
| 4 | A source flags an item, under 6 points | Suspicious | 5 | `item-suspicious` |
| 5 | 6 points or more | Suspicious | 5 to 7 | `points-suspicious` |
| 6 | A required check was not answered | Inconclusive | 5 | `not-checked` |
| 7 | The sender is proven | Safe | the points, at most 4 | `sender-proven` |
| 8 | Otherwise | Inconclusive | 5 | `nothing-found` |

Confidence is the share of checks that answered, in percent. It is 100 for a deny-listed result.

A stored workflow is validated again each time it runs: a version row can be changed in the database. One that is not
valid runs no check; its run ends Inconclusive, score 5, confidence 0, rule `invalid-workflow`, with the first problem
as its reason. A workflow has at most 60 blocks (the limit of the design). Each step of a run reads the whole graph, so
a run costs about the square of its size: 60 blocks walk in a few milliseconds, 5,000 would take over a minute. A
definition over 60 blocks is refused before anything else of it is read.

### No mail is Safe without a trusted server

The sender is proven only when a server named in `scoring.trusted_authserv_ids` reports DMARC pass for a company sender,
every artifact of the case is allow-listed or the company's own, and nothing is attached. **While
`scoring.trusted_authserv_ids` is empty, no mail is Safe.** A mail file is never proven either, because anyone can write
its headers. A case from a web upload is never proven, for the same reason.

## Editing workflows

The endpoints need the `manage_workflows` permission, held by the `Admin` and `CERT` groups. Only mail workflows exist.

| Method and path (under `/api/`) | Does |
|---|---|
| `GET workflows/` | The mode and every workflow, with the one that runs |
| `POST workflows/` `{name, copy_of}` | A copy of a workflow, as a draft |
| `GET workflows/blocks/` | The checks a block can name, their outputs, and what a decision can compare |
| `GET workflows/<id>/` | The draft, its revision and the published versions |
| `PATCH workflows/<id>/` `{name, description, archived}` | Changes any of the three |
| `DELETE workflows/<id>/` | Deletes it with its draft and versions |
| `PUT workflows/<id>/draft/` `{definition, revision}` | Saves the draft and lists its problems |
| `POST workflows/<id>/publish/` `{revision, note}` | The draft as the current version |
| `GET workflows/<id>/versions/<number>/` | One published definition |
| `POST workflows/<id>/use/` | Makes this the workflow compare mode runs |
| `POST workflows/<id>/try/` `{case_id}` | Runs the draft on a past mail case |

- The shipped workflow is copied, never edited, renamed, archived or deleted. It can be chosen again at any time.
- The chosen workflow cannot be deleted until another one is chosen. One whose runs are still stored on cases cannot be
  deleted until those runs expire (`workflows.retention_days`); archive it instead.
- An archived workflow is left out of the list unless "Show archived" is ticked, and cannot be chosen. The chosen one
  cannot be archived. Its draft and versions stay, and unarchiving brings it back.
- A save names the revision it started from. When the draft has moved, it is refused (409) and says who changed it.
- A draft with problems is saved but cannot be published. A definition is at most 200,000 bytes and 60 blocks.
- Published versions never change. Publishing a definition published before makes that version current again.
- **Publishing does not switch what runs.** Once a workflow is chosen with `use`, its later publications run at once.
  Until a choice is made, the shipped starter runs.
- Leaving a check out never makes a mail safer: a run that misses one of the base checks that can find something wrong
  is never Safe (`SAFE_NEEDS` in `workflows/runner.py`).
- `try` writes nothing, starts no analyzer and uses the stored reports only. `reports_expired` is true for a case older
  than 30 days, whose analyzer reports are deleted. It needs the analyst view of the case.
- Creating, renaming, describing, archiving, deleting, publishing and choosing a workflow are written to the audit log (`audit.workflows`), without the definition.

## Import, export and running from a script

The editor's "Export" downloads the workflow as JSON (`{"format": "suspicious-workflow", "version": 1, "name", "definition"}`).
"Import" on the list makes a new workflow from such a file; a file that would not pass Check is refused and creates nothing.
Over the API that is `POST /api/workflows/` with `name` and `definition` in place of `copy_of`.

A script can run a workflow with an API key (issued from the Django admin, for a user who holds `manage_workflows`):

```bash
curl -H "Authorization: Token $KEY" -H "Content-Type: application/json" \
  -d '{"case_id": 42, "published": true}' https://<host>/api/workflows/<id>/try/
```

`/try-pasted/` takes `{"mail": "<the whole mail>"}` instead of a case. With `published` the published version runs, and
without it the saved draft. Neither writes anything or changes a verdict.

## The editor page

Menu entry **Workflows** (`/workflows`, `/workflows/:id`). It is shown to, and open to, users with `manage_workflows`
(`Admin` and `CERT`); anyone else is sent away. It calls only the endpoints in "Editing workflows".

- **List.** Every workflow, which one runs, and its published version. "New workflow" copies an existing one under a
  new name, and "Last edited" says who saved each draft last.
- **Edit details, Archive, Delete.** In the editor header of a workflow that is not shipped: its name and a description
  of up to 500 characters, hiding it from the list, and removing it. Delete asks first.
- **Editor.** The steps in flow order on the left, the settings of the selected step on the right. A check has a label,
  a check to run and a Required switch. A decision has branches, each with a name, "all" or "any" and conditions
  (an output of an earlier check, an operator that fits its type, a value, and `over` for checks that give several
  results). Each way out of a step ("When done, go to") picks the next step; "Add a check after" and "Add a decision
  after" put a new step on a way. Everything works from the keyboard. The shipped starter is read only: "Copy to edit".
- **Graph.** The switch "Steps | Graph" shows the draft as a graph, left to right, laid out automatically (nothing about
  the layout is saved, boxes cannot be moved). Click a box to open its settings. Drag from a way's dot to another box to
  connect it; a link that would make a loop, leave End, go to Start or to the same step is refused with a reason. Drop it
  on empty space to add a check or decision there. Delete removes the selected box (not Start or End) or arrow. A way
  with no link is drawn as a dashed arrow to End, because that is where the run goes. The steps list stays the way to do
  everything from the keyboard. Library: `@xyflow/react`.
- **Save draft, Check, Publish.** Check saves the draft and lists the problems the server finds, each pointing at its
  step. Publish asks for a note and is off while the draft has unsaved changes or problems. If someone else saved the
  draft first, the page says who and when, and offers "Load their version" or "Keep mine" (the next save then
  overwrites on purpose). Leaving the page with unsaved changes asks first.
- **Run this workflow.** For a published workflow that does not run yet. Compare mode then runs this one on finalised
  mails (after a confirmation). Nothing else changes: the workflow still decides nothing.
- **History.** The published versions, a comparison of any two (steps added, removed, changed, and ways rerouted) and
  "Load into draft", which is how to go back: it is an unsaved edit that is then saved and published.
- **Try on a past case.** Runs the saved draft on a past mail case and shows the result in the same layout as the case
  page. Unsaved changes are not tried, and the page says so. Reports older than 30 days are deleted, so checks that
  need them ran without; the page says that too.

Not there yet: boxes you place yourself, greying of checks whose connector is off, a note of what a check
sends outside, and a switch for the mode.

In the Graph view a check's `no_data` way is orange and `failed` is red. Their arrows are drawn only for the selected step
when they go where `done` goes; one that goes elsewhere is always drawn. The "+" on an arrow puts a step there. However a step is added, after a check's `done` the ways that followed it
move with it, and a new check passes all of its ways on. The list of steps to add can be searched. "Find a step" selects a step and centres on it, and a small map shows where you are.

## Reading the case section

The investigation page shows **Workflow comparison** when a run is done for the case, to users with the analyst view of
it. It shows the newest run.

- The workflow and its version, the run time and when it finished.
- **At the time of the run**: today's verdict when the run finished. The case may have changed since.
- **Workflow**: its verdict and points.
- One line for each check reached, with its worst item. Open "more in" for the other items.
- "Failed", "Skipped" or "No data" means that part was not checked. It does not mean clean.
- **Decided by**: the rule of the table above, and its reason.
- **Not reached**: checks the graph did not run, for example after a deny list hit.
- A count of links or domains left out by the limit.

The same data is at `GET /api/investigations/<case_id>/workflow-run/`. Runs, steps and versions are read-only in the
Django admin.

## Measuring

`workflow_compare` runs the workflow on labelled mails and prints counts. It writes nothing to the database and shows
nothing of a mail. It uses the chosen workflow, else the published starter version, else the shipped file. It does not
need compare mode to be on.

```bash
# past mail cases that have an analyst verdict, beside today's own verdict
python manage.py workflow_compare --cases

# folders of mail files, each with its label: Safe, Unwanted or Dangerous
python manage.py workflow_compare --mails /path/a --label Dangerous --mails /path/b --label Safe
```

Options: `--limit N` (with `--cases`, the newest N), `--layers base,connector` (default both), `--json FILE`.

For each set it prints: mails read and failed, mails with a failed check, the labels against the levels, three rates with
their intervals (Dangerous called Safe, Safe called Dangerous, Inconclusive), the deciding rules, and in how many mails
each fact fired.

Mail files and cases do not give the same items, so read them apart. A mail file has no stored reports (the reputation
check is skipped) and proves no sender. Keep mail and datasets out of the repository.

Numbers on public mail sets, before and after the latest checks:
`docs/plans/2026-12-14-workflow-first-measurement.md` in the repository.
