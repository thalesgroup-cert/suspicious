# Sign-in settings Implementation Plan

**Goal:** LDAP and OIDC sign-in set by a superuser in the web UI, applied without a restart.
**Spec:** docs/specs/2026-12-26-sign-in-settings-design.md
**Execution:** native, one fresh reviewer at the end.

## Global Constraints
- Superusers only (API and page). Secrets never returned, logged or put in history.
- No migration. No new dependency.

## Review Focus
1. An existing `settings.json` install signs in as before, and saving the page unchanged alters nothing.
2. A stored secret never reaches a server it was not typed for (page, test, deploy, file change).
3. Nothing configured, or a broken directory or provider, never blocks a local password sign-in.
4. An Admin who is not a superuser cannot read or change any of it.
5. An emptied LDAP or OIDC server turns that sign-in off.

## Tasks
1. **Readers** `settings/config.py`: moved and bound secrets for both sections, `authentication.oidc` in
   the backend scope. Test `settings/tests/test_sign_in_readers.py`.
2. **LDAP live** `profiles/ldap_backend.py` (`ConfiguredLDAPBackend.authenticate` builds its
   `LDAPSettings` from `get_section`), `profiles/profiles_utils/ldap.py`
   (`connection_options(cfg) -> dict`, used by the backend and `initialize_ldap`), `suspicious/settings.py`
   drops the boot-time block. Test `profiles/test_ldap_backend.py`.
3. **OIDC live** `api/views/oidc.py` reads `oidc_config()`; discovery cached per provider and CA;
   `GET /api/oidc/status/ -> {"enabled": bool}`. Test `api/tests/test_oidc_config.py`.
4. **API** `settings/sign_in.py` + `api/views/sign_in.py`: `GET/PUT /api/settings/sign-in/`,
   `POST /api/settings/sign-in/test/<ldap|oidc>/`. Test `api/tests/test_sign_in.py`.
5. **UI** `SignInPanel.tsx`, settings section for superusers, SSO button from the status. Vitest.
6. **Docs** CHANGELOG, CONFIG.md 2.8, VAULT.md, `docs/testing/browser-checks/sign-in-settings.md`.
