# Mail signals

A built-in analysis connector, `mail_signals`, with one analyzer, `Suspicious_Mail_Signals`. Off by default. Nothing leaves the platform.

It reads the real header block of the reported mail from the object store (the `.headers` object) and records facts about how the mail was made and sent. The report is level `info` with a weight of 0.1 (tier 3) and never votes: it is there for analysts to read, and for `score_replay` to count over past cases before any signal is given a weight.

## Why not the header analyzer

`Mail_Header_Analyzer` is given the `str()` of a dict with one value per header name. A repeated header (every `Received` but the last) is lost and `Authentication-Results` is not readable, so it reports SPF, DKIM and DMARC as "none" for mails that pass. This connector reads the block itself.

## What it records

| Signal | Fact |
|---|---|
| `message_id` | present or not, its domain, whether it matches the sender's domain (RFC 5322) |
| `thread` | a "RE:" or "FW:" subject with no In-Reply-To or References |
| `received` | hops, `with` keywords (RFC 3848), whether the times rise (120 s tolerance), Date to first hop |
| `authentication_results` | each header, the server that stamped it, SPF, DKIM, DMARC, ARC, and `trusted`: whether that server is one named in `scoring.trusted_authserv_ids` (see below) |
| `automation` | Auto-Submitted (RFC 3834), List-Unsubscribe (RFC 2369, 8058), Precedence, X-Mailer |
| `envelope` | Reply-To, Return-Path and Sender against From, and X-Originating-IP. A Reply-To on another domain sends the answer elsewhere; a Return-Path on another domain is normal for provider mail, so it is only said next to another unusual fact |
| `platform` | Microsoft 365 headers: AuthAs, MessageDirectionality, and SCL, SFV, CTRY from X-Forefront-Antispam-Report. Believe only your own tenant's. A high SCL (5 or more) is said in the notes; "anonymous incoming" is recorded only, since it is true of all external mail (21 of 27 in the test corpus) |
| `text` | invisible characters and words mixing alphabets in the subject and the sender's name, more than one From |

The report's `notes` list says in words what is unusual. Failed SPF, DKIM or DMARC come first. A Message-ID made by another domain is stated only next to another unusual fact, because a relay or mailing provider does it on most legitimate mail (17 of 27 mails in a test corpus).

## How it is stored

The report has no observable of its own. It hangs on the mail's header row (`AnalyzerReport.mail_header`) with type `mail_archive`; the case is tied to it by the ledger as for any analyzer. No migration.

## Enable

Settings > Connectors > `mail_signals`. A mail with no readable header block (no archive, or fewer than two header lines) gets no report; a store outage gets none either.

## Believing Authentication-Results

A sender can write any Authentication-Results header, so a `spf=pass` is worth something only when one of your own
servers stamped it. Name them in `scoring.trusted_authserv_ids` (the setting the allow-list and AI override already use;
the authserv-id is the first word of the header, for example `mx.meridian.example`).

- **Set:** every result carries `trusted: true` or `false`. A failure from a server that is not yours is kept in the report
  but left out of the notes, and when none of the mail's results comes from your servers the notes say the sender's
  authentication is unknown. A result that names no server is never trusted.
- **Unset (the default):** `trusted` is `null`, nothing can be told apart, and a failure in the notes is marked
  "not verified".
