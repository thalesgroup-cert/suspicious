# Mail consistency

A built-in analysis connector, `mail_consistency`, with one analyzer, `Suspicious_Mail_Consistency`. Off by default. It asks one question about a reported mail: **does the sender fit the conversation the mail sits in?** The target is conversation hijacking: an attacker who replies from a look-alike domain with the real history pasted in, or who fakes a conversation.

For now it **only records**. The report holds the facts, their points and the reason for each (level `info`); it never votes and a mail with nothing to report gets no report. Admin and CERT read the facts on real mail for a few weeks (suggested: 4) before anything is allowed to count.

Mail is read in English, French, Italian and Spanish: the labels of a pasted header block ("De :", "Envoyé :", "Da:", "Inviato:", "Enviado el:") and the line that introduces a quote ("a écrit :", "ha scritto:", "escribió:").

## What it finds

| Fact | Points | Meaning |
|---|---|---|
| `thread_lookalike` | 3 to 12 | the sender's domain is a near-miss of a domain that took part in the quoted conversation, and is not one of them. The same name on another extension counts 3 (a company on `.com` and `.fr` is common); look-alike characters or a letter off count 12; a name that contains the other, 8 |
| `reply_to_lookalike` | 3 to 10 | the Reply-To domain imitates the sender's domain or a quoted participant's, and is neither: the look-alike hidden only in the Reply-To |
| `fake_history` | 6 or 8 | a header block (From, Sent, To, Subject) is pasted into the text, the mail has no `In-Reply-To` or `References`, it is not a forward, and the new text above is much shorter than the quote. 8 if the subject says "Re:" |
| `self_reply` | 10 | the sender is the only visible recipient (the real ones are hidden), the mail carries a quoted conversation, and its first link goes to a domain that the sender, the Reply-To and the quote never mention |
| `display_name_of_employee` | 2 to 8 | the display name is that of an active employee, and the address is outside the company. 4; 8 on a free mail provider; halved when three or more employees share the name. Nothing from the directory is shown |
| `directory_name_mismatch` | 3 | the sender uses a **company address**, its owner is an active person, and the display name is not theirs (a name that cannot be judged, such as one word or an address, is left alone) |
| `former_employee_sender` | 8 | the sender uses a company address that belongs to a person who is **no longer active** in the directory: a dormant or taken-over account. Needs a directory that keeps people who left, flagged not active |
| `unknown_internal_sender` | 4 | the sender uses a company domain, but **nobody in the directory has that address**. The noisiest of the five: shared mailboxes, service accounts and lists are not people, so list them in `internal_sender_exceptions` |
| `attachment_missing` | 4 | the sender's own text says something is attached ("please find attached", "ci-joint", "in allegato", "adjunto") and the mail has no attachment |
| `attachment_only_images` | 4 | the text says a document is attached, and the only attachments are images (a signature logo, perhaps) |
| `attachment_name_differs` | 5 | the text names a file (`invoice_2026.pdf`) and no attachment has that name |
| `attachment_kind_differs` | 4 to 8 | the text speaks of an attached PDF, invoice or spreadsheet, and the real type, read from the content, is a program, disk image, script or page (8), a web page (6) or an archive (4) |
| `filename_repeats_password` | 8 | a file name holds the password the text gives for opening it, which lets a mail filter read it |
| `filename_has_recipient` | 3 | the file name holds the recipient's name, from an outside sender |

Points are a starting proposal, grouped and capped so facts that tend to come together count once (thread 15, Reply-To 12, history 10, self-reply 12, identity 10, attachment 12). Nothing from the directory is shown in any fact, not even the owner's name. They are meant to be checked on real mail first.

Left alone on purpose: forwards (mail clients do not give them thread headers), bounces, calendar mail, attached messages, auto-generated and list mail.

## The company directory

The directory (LDAP) is asked in two directions, one bounded search each (25 entries, 5 seconds), cached for ten minutes: for a sender **outside** the company's domains, whether the display name is an employee's; for a sender **on** a company domain, who holds the address (an active person, a person who is no longer active, or nobody). Nothing is copied into the database, so "active" is what the directory says now. It reuses the LDAP login's connection and base DN, so `authentication.ldap` must be configured; without it that one check is skipped and the others still run. A directory that cannot be reached means "unknown": the check says nothing.

Settings > Connectors > `mail_consistency`:

| Setting | Default | |
|---|---|---|
| `directory_check` | on | ask the directory at all |
| `name_attributes` | `displayName,cn` | the attributes that hold a person's full name |
| `active_filter` | `(Tpresent=true)` | the filter that keeps active people, as the LDAP login uses |
| `mail_attributes` | `mail` | the attributes that hold a person's addresses; add alias attributes if you have them |
| `internal_sender_check` | on | compare a company-address sender with the directory (the three facts above) |
| `attachment_check` | on | compare the text's claims about attachments with the attachments (the six `attachment_*` and `filename_*` facts); only the sender's current text counts, not quoted history, a signature or a warning such as "do not open attachments" |
| `internal_sender_exceptions` | empty | addresses to leave alone (shared, service and list mailboxes), comma separated, `*` allowed: `noreply@corp.example, *@service.corp.example` |

A name matches when every part is in the same attribute, in any order, with titles and a bracketed note ignored; each part is tried as written and without accents. A directory entry with a middle initial does not match. How accents compare depends on the directory's matching rules (checked on OpenLDAP only; not on Active Directory).

## Check that it works

A wrong attribute or active filter finds nobody, which looks exactly like "no impersonation". So the connector's **health check tests the settings on a small sample of real directory entries** (one page of five), and says in plain words what is wrong:

| Health says | Fix |
|---|---|
| the directory cannot be reached | `authentication.ldap` (server, bind, base DN) |
| no active person matches the filter | `active_filter` |
| active people were found, but none has a full name in the attributes | `name_attributes` |
| active people were found, but none has an address in the mail attributes | `mail_attributes` |
| the directory check is verified (a sample of N active people, M with a full name, K with an address) | nothing: the lookup can work |

Look at it in Settings > Connectors > `mail_consistency` before reading an empty list as "no attacks". It cannot tell whether a name in a mail would match a particular employee (a middle initial still does not), so once, look a real colleague up by hand: send yourself a mail from a free address with a colleague's name as the display name, report it, and the fact should appear. Tested against a throwaway OpenLDAP with the right settings, a wrong filter, a wrong attribute, a filter that matches nobody and an unreachable host, and for the address lookup with an active person (also through an alias address and in another letter case), a person who is no longer active, an unknown address and a hostile one; not against your directory.

## Review what it recorded

Settings > Integrations > **Mail consistency review** (Admin and CERT) lists the cases that got at least one fact in the last 28 days, newest first: the subject and sender, each fact with its points and reason, and a link to the case. Switch the window to 7 or 90 days at the top.

For each case choose **False alarm** or **Confirmed** (and **Clear** to take a mark back). The line above the list counts them: how many mails raised facts, how many were marked false alarms, how many confirmed, how many are still not reviewed. That count is what the log-mode period is for. Run the connector for about four weeks, mark what you read, and only then decide whether any check may count towards a verdict (`score_replay` on a copy of production data is the other half of that decision).

- The mark is per case, not per fact. A case with two facts where one is right and one is wrong should be marked by what you would do with it, and the reason you chose can go in a case comment.
- Only the newest 200 cases are listed; the counts cover the whole window.
- A mark belongs to its case: when the case is deleted, the mark goes with it.
- Nothing here changes a verdict, a score or the mail itself.
- API: `GET /api/settings/consistency-review/?days=28` and `PUT /api/settings/consistency-review/<case id>/` with `{"verdict": "false_alarm" | "confirmed" | null}`, both for accounts that hold `manage_settings`.

## Limits

- Only the reported mail is seen, never the recipient's mailbox, so "first contact" cannot be known.
- A mail whose quoted history was removed, or is an image, gives no history and the history checks stay silent.
- `self_reply` looks at the first link in the text. A link hidden behind an HTML button counts only when the text has none of its own.
- A conversation hijacked inside a really compromised mailbox (real domain, real thread headers) is invisible to these checks.
- **No false-alarm rate has been measured.** The checks were run on 400 real phishing mails (no error, the slowest 32 ms, one fact) and a probe of 18 well-known sibling domain pairs showed that the same name on another extension is common in genuine threads, which is why it counts for little. Real legitimate mail is what the review period is for.

## Enable

Settings > Connectors > `mail_consistency`; the role name (`Suspicious_Mail_Consistency`) can be left alone. Its weight starts at 0.1 (tier 3) and does nothing while the report only records.
