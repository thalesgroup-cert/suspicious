# Sign-in settings (LDAP, OIDC) on the Settings page

## Why
The last part of "nothing set in files": the directory and the single sign-on provider are still read
from `settings.json`, and only when the process starts.

## Approaches
- **A. Read the settings at each sign-in (chosen).** No restart; same on Compose and Helm. Needs a small
  LDAP backend class of our own.
- B. Save, then restart the containers by hand: the web UI alone is not enough, and a typo shows late.
- C. The app reloads its own processes on save: fragile across web, worker and Helm.

## Design
- **Who:** superusers only. Single sign-on matches accounts by e-mail and LDAP by username, superuser
  accounts included, so whoever chooses the server can sign in as them.
- **Page** Settings > Sign-in, saving into `authentication.ldap` and `authentication.oidc`.
  - LDAP: `server_uri`, `bind_dn`, bind password, `base_dn`, `filter`, `verify_ssl`, `ca_certificate`.
  - OIDC: `server_url`, `client_id`, client secret, `scopes`, `redirect_uri`, `ca_certificate`; the
    redirect URI in use is shown.
- **Secrets:** write-only; stored as `integrations.ldap.bind_password` and
  `integrations.oidc.client_secret` (the shipped Vault policy), the old paths still read; a secret typed on
  the page is used only for the server it was typed for. Saving or testing against another server, account,
  certificate check or CA asks for it again.
- **Live:** sign-in, the profile sync and the directory lookups read the settings when they run.
- **Tests without saving:** LDAP: reach the server, bind, read the base, optionally find one username.
  OIDC: read the provider's document and keys, and ask the token endpoint with a made-up code, which tells
  a refused client secret from an accepted one.
- **Login page:** the SSO button shows only when OIDC is set up.
- **Existing installs:** values show on the page; what is saved there is kept at each deploy.
- **Lockout:** none; local accounts stay.

## Not in scope
Directory groups to roles; the profile sync's fixed filter; LDAP STARTTLS (use `ldaps://`).
