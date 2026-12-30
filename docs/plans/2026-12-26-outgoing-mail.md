# Outgoing mail page Implementation Plan

> Execution: native, one fresh reviewer on the whole branch at the end (as for part 4a).

**Goal:** set outgoing mail on the Settings page. **Spec:** docs/specs/2026-12-26-outgoing-mail-design.md

## Global Constraints
TDD. American spelling in UI. No new dependency. A password is never returned, logged or kept in history.
No real mail content; tests use `.example` names.

## Review Focus
1. Existing install: current values show, saving unchanged changes nothing and asks no password.
2. A deploy (`seed_config`) after a page save keeps the saved values.
3. A stored password never reaches a server it was not typed for.
4. Fresh install, nothing set: no mail path crashes.
5. A CERT user calling the API gets 403.

## Tasks
1. **Readers** — `settings/config.py` (`get_section`: `email` merges its subsections; SMTP password from
   `integrations.smtp.password` then `email.smtp.password`, uncached), `suspicious/_config_common.py`
   (default `email.links.submissions`), the two `portal_url` lines, `import_feeder_config` (new secret path).
   Tests: `settings/tests/test_outgoing_readers.py`.
2. **API** — `settings/outgoing_mail.py` (fields, validation, `save`, `send_test`),
   `api/views/outgoing_mail.py`, urls `settings/outgoing-mail/` (GET, PUT) and `settings/outgoing-mail/test/`.
   Payload: `{smtp:{server,port,tls,username,has_password}, sender, content:{team_name,footer,global_domain,
   website}, templates:{acknowledgement,review,final,reassessed}, links:{...}, socials:{...}}`; PUT takes the
   same shape plus `smtp.password`. Tests: `api/tests/test_outgoing_mail.py`.
3. **Feeder** — `send_mail_service.login` and the sender fallback (`_api_to_feeder_json` passes
   `mail.sender`). Tests: `email-feeder/tests/test_outgoing.py`.
4. **Page** — `OutgoingMailPanel.tsx`, section `outgoing_mail` (ingestion group, `manage_feeder`), `api.ts`.
   Tests: `__tests__/OutgoingMailPanel.test.tsx`.
5. **Docs** — CHANGELOG, CONFIG.md 2.10, browser check.
