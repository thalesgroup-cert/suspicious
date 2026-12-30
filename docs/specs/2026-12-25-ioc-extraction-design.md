# IOC extraction redesign: design

Date: 2026-12-25. Status: approved 2026-12-25.

## Why

A test of the current extraction on 53 made-up cases left 23 clean. It takes hashes from URL tokens
and markup, reads version numbers as IP addresses, ignores defanged values, drops URLs with an IP
host, and reads nothing from HTML text, forms, images, the subject or the headers. It keeps only the
registered domain, never the host name. Nothing records where a value was found.

## Goals

- Every value found is recorded once, with each place it was seen and whether it is analyzed.
- A rejected value is kept with its reason, so a rule can be checked.
- Existing analysis, scoring and tables keep working. No production data is moved.

Not goals: a new scoring model; reading PDF or Office files; importing STIX or CSV feeds; replacing
the five existing tables.

## Approach

Chosen: **add a findings layer** beside the URL, IP, hash, domain and mail address tables.
Rejected: one new table per type (grows with every type); merging the five tables (migration of
production data and a rewrite of scoring, API and screens).

## Types

**Analyzed** (also written to the existing tables): URL, domain, IPv4, IPv6, MD5, SHA-1, SHA-256,
email address, file (attachments, as today).

**Recorded only** (new tables; connectors may send them): host name, SHA-512, ssdeep, file name,
email subject, message ID, sender display name, user agent, CVE, phone number, IBAN,
cryptocurrency wallet (Bitcoin, Ethereum).

**Not extracted from mail** (endpoint indicators, to match against sandbox reports later): registry
key, file path, mutex, process, software, MAC address, user account, autonomous system,
certificate. ATT&CK technique IDs are tags, not indicators.

## Places read

Plain text; HTML visible text; link, image map, form, iframe, image and meta refresh targets and CSS
`url()`; calendar invitations; subject; From, Reply-To, Return-Path, Sender; Received and
X-Originating-IP; User-Agent and Message-ID; attachment names; text, HTML and SVG attachments (by
content, not only declared type); zip members (through `workflows/unpack.py` and its limits); QR
codes from the mail preview.

## Rules

1. Defanging is undone first, by a few strict rules: brackets count only when they touch the text on
   both sides. The `ioc-fanger` library was tried and rejected: it turns `noon (at) the` into an
   address and `f(.)` into `f.`. The text as written is kept.
2. A hash counts only in readable text or a file. One inside a URL, an HTML attribute, CSS or a
   message ID is rejected with that reason.
3. An IP must parse with `ipaddress` and be public. A dotted number after "version", "build",
   "section" or "v" is rejected.
4. Only `http`, `https` and bare `www.` make a URL. `mailto:`, `tel:`, `data:`, `javascript:`,
   `cid:`, fragments and relative links do not. Trailing punctuation and unmatched brackets are cut.
5. A bare domain needs a public suffix. A bare name ending like a file (`.zip`, `.mov`, `.sh`,
   `.py`, `.md`, and image names such as `logo@2x.png`) is a file name, not a domain or address.
6. IBAN must pass the mod-97 check. A phone number must be written in international form (`+…`).
7. Allow-listed values and the organisation's own domains are recorded as such and not analyzed.
8. At most 500 values per mail; the rest are counted and logged.
9. Per mail: at most 4 MB of text is read and 10 seconds spent. The text of the mail is read before its
   attachments, and the result says when something was left unread.
10. Under the cap, the places a value can come from take turns, so one flooded place cannot push out the others.
11. In a sender header, an address written in the sender's name, before the address proper, is recorded only.
12. A URL, domain or IP seen only as an image or in a style is recorded, not analyzed (decided 2026-12-25 after
    the first comparison: they were over a third of the new values).
13. A hex string that is part of an address, path or query is never a hash, with or without `http://`, also when
    the link is broken after `/` or `=`.

Known limit: a bare hex string in readable text (a commit ID, an ID without dashes) is still taken
as a hash. Nothing in the text tells them apart.

## Data

- `Indicator`: `kind`, `value`, `value_sha256` (unique with `kind`), `first_seen`, `last_seen`.
- `Sighting`: `indicator`, exactly one of `mail` or `observable_group`, `place`, `raw` (the matched
  text only, at most 2048 characters), `decision` (`analyze`, `record`, `rejected`), `reason`,
  `extractor_version`.

Sightings are deleted with their mail or group; an indicator with no sighting is removed by the
monthly old-reports cleanup. A sighting is visible to whoever can see the case. Both tables are new, so rolling
back means emptying them first: an older release cannot delete a mail they point at.

## Parts

1. **Extractor**: a pure module (parsed mail in, findings out), tested with the bench cases. No
   database, no network. `meioc.py` keeps SPF, DKIM and header parsing.
2. **Tables and mail pipeline**: a setting `ioc.extractor = old | new`, default `old`. With `new`,
   findings are saved and the `analyze` ones go to the existing `ArtifactService`. A command compares
   both extractors on stored mails before anyone switches.
3. **Later, each with its own design**: the findings in the case screen; connector type mapping
   (MISP, TheHive, OCSF, including IP direction); analyzing host names; MISP warninglists.

## Effects to check before switching

The analyzed values change, so verdicts can change: fewer false hashes, more domains and addresses.
Sender and Reply-To domains become analyzed. **Received server IPs are recorded, not analyzed**: a
legitimate mail has several, and headers before our own server can be forged. The compare command
reports both the values and the analyzer runs that would be added.

## Left to the builder

Module and app placement, the compare command's output, the exact phone and wallet patterns.
