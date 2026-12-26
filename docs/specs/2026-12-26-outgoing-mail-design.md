# Outgoing mail on the Settings page

Part 4b of "no configuration file to edit". Approved 2026-12-26.

## Intent
An install configured only in the web UI must be able to send its case mails: the SMTP server, the sender,
the texts and the links are set on a page, and a test mail shows whether it works.

## Approaches
- **A, chosen:** a page that saves into the sections the app already reads (`email.*`, `branding`).
- B: fields on the `smtp_notify` connector's page. Rejected: the feeder, TheHive, pattern watch and the disk
  monitor use the same settings, so switching that connector off would mislead.
- C: new tables. Rejected: more code, every reader changes, one mail server only.

## Design
- **Who:** `manage_feeder` (Admin role and superusers). CERT users do not see the page and get 403.
- **Server:** host (empty turns mail off), port, STARTTLS, login, password, "Send a test mail to me".
- **Sender and texts:** `branding.contact_email`; team name, footer, company domain, website; four subject
  lines (acknowledgement, review, final, analysed again). A subject accepts only `{case_id}` and `{result}`
  where the code fills them, and no line break.
- **Links:** submissions portal, glossary, security contact and its text, inquiry contact and its text, five
  social pages. Web addresses are http(s); the two contacts may be `mailto:`.
- **Password:** secret store, `integrations.smtp.password` (the shipped Vault policy allows `integrations.*`);
  `email.smtp.password` is still read when the new key is empty. Never returned. Read uncached. It must be
  typed again when the server, port, STARTTLS or login changes, and when a login is set with none stored.
- **Test mail:** to the signed-in user's own address, with the form's values. Fixed sentence per failing step
  (connect, encryption, login, send), never the server's text.
- **Deploy:** what the page saves is kept over `settings.json` (`page_values`), as on the connector page.

## Fixes this needs
- `get_section("email")` must include what was saved per subsection (`email.smtp`, `.content`, `.links`,
  `.socials`, `.templates`); today case mails would not see it, nor what the 4a import wrote.
- `links.submissions` unset crashes the final and "verdict changed" mails. It defaults to
  `https://<DOMAIN_CORP or localhost>/submissions`, and the code tolerates it being empty.
- The feeder logs in only with a login and a password, and sends from the sender address when there is no
  login.

## Non-goals
Sign-in settings (4c), `email.domain_aliases`, a company-domain list (domains come from Watcher legit
domains, the sender address, the SMTP login and the company domain field).

## Call made by the builder
The permission is reused from the feeder rather than added: the same people, no migration.
