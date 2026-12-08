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

Points are a starting proposal, grouped and capped so facts that tend to come together count once (thread 15, Reply-To 12, history 10, self-reply 12, identity 10). They are meant to be checked on real mail first.

Left alone on purpose: forwards (mail clients do not give them thread headers), bounces, calendar mail, attached messages, auto-generated and list mail.

## The company directory

The display-name check asks the directory (LDAP) **when the sender is outside the company's domains**: one bounded search (25 entries, 5 seconds), cached for ten minutes. Nothing is copied into the database, so "active" is what the directory says now. It reuses the LDAP login's connection and base DN, so `authentication.ldap` must be configured; without it that one check is skipped and the others still run. A directory that cannot be reached means "unknown": the check says nothing.

Settings > Connectors > `mail_consistency`:

| Setting | Default | |
|---|---|---|
| `directory_check` | on | ask the directory at all |
| `name_attributes` | `displayName,cn` | the attributes that hold a person's full name |
| `active_filter` | `(Tpresent=true)` | the filter that keeps active people, as the LDAP login uses |

A name matches when every part is in the same attribute, in any order, with titles and a bracketed note ignored; each part is tried as written and without accents. A directory entry with a middle initial does not match. How accents compare depends on the directory's matching rules (checked on OpenLDAP only; not on Active Directory).

## Check that it works

A wrong attribute or active filter finds nobody, which looks exactly like "no impersonation". So the connector's **health check tests the settings on a small sample of real directory entries** (one page of five), and says in plain words what is wrong:

| Health says | Fix |
|---|---|
| the directory cannot be reached | `authentication.ldap` (server, bind, base DN) |
| no active person matches the filter | `active_filter` |
| active people were found, but none has a full name in the attributes | `name_attributes` |
| the directory check is verified (a sample of N active people, M with a full name) | nothing: the lookup can work |

Look at it in Settings > Connectors > `mail_consistency` before reading an empty list as "no attacks". It cannot tell whether a name in a mail would match a particular employee (a middle initial still does not), so once, look a real colleague up by hand: send yourself a mail from a free address with a colleague's name as the display name, report it, and the fact should appear. Tested against a throwaway OpenLDAP with the right settings, a wrong filter, a wrong attribute, a filter that matches nobody and an unreachable host; not against your directory.

## Limits

- Only the reported mail is seen, never the recipient's mailbox, so "first contact" cannot be known.
- A mail whose quoted history was removed, or is an image, gives no history and the history checks stay silent.
- `self_reply` looks at the first link in the text. A link hidden behind an HTML button counts only when the text has none of its own.
- A conversation hijacked inside a really compromised mailbox (real domain, real thread headers) is invisible to these checks.
- **No false-alarm rate has been measured.** The checks were run on 400 real phishing mails (no error, the slowest 32 ms, one fact) and a probe of 18 well-known sibling domain pairs showed that the same name on another extension is common in genuine threads, which is why it counts for little. Real legitimate mail is what the review period is for.

## Enable

Settings > Connectors > `mail_consistency`; the role name (`Suspicious_Mail_Consistency`) can be left alone. Its weight starts at 0.1 (tier 3) and does nothing while the report only records.
