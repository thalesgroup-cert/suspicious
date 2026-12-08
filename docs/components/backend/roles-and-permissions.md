# Roles and permissions

Access today is decided by asking "is the user in group X?" with the group names written out where each check lives.
This page records what exists, the permissions that now stand beside it, and the steps to switch over. Board card:
"Django permissions instead of role-name checks".

## Roles and scope groups

Django groups serve two purposes:

- **Roles**: `Admin`, `CERT`, `CISO`. `CISO` is granted and revoked with the user's `CISOProfile` (`profiles/signals.py`).
  `Champions` is a legacy name that LDAP may not set (`RESERVED_GROUP_NAMES`); no API check uses it.
- **Scope**: a country code or a region name, set from LDAP. These carry no permission; the dashboard and
  `scoped_case_queryset` use them to decide which cases a user sees. A CISO's scope is a pipe-separated string in
  `CISOProfile.scope` that resolves to such groups.

## The permissions (declared, not yet used)

Roles are `Admin`, `CERT`, `CISO` and, for the blocklist poller, `BlocklistReader`. Declared on `profiles.Access` (an unmanaged model: no table). `profiles/roles.py` holds the codes and which role has which;
`migrate` creates the role groups if they are missing and grants them (`post_migrate`, idempotent, never removes a
permission added by hand).

| Permission (`profiles.<code>`) | Admin | CERT | CISO | Replaces |
|---|:-:|:-:|:-:|---|
| `investigate` | yes | yes | yes | `IsInvestigator`, `user_is_investigator` (investigations.py) |
| `edit_case` | yes | yes | | `IsCaseEditor` |
| `manage_settings` | yes | yes | | `IsAdminOrCERT` (settings and many views) |
| `view_stats` | yes | yes | yes | `StatsReadPermission` |
| `dashboard_all_scopes` | yes | yes | | `is_elevated` (dashboard_scope.py) |
| `view_all_submissions` | yes | yes | | global groups in `api/permissions/submissions.py` |
| `view_scoped_submissions` | | | yes | the CISO branch of `submission_queryset` |
| `view_ai_model` | yes | | yes | `IsAdminOrCISO` |
| `manage_ai_model` | yes | | | `IsAdmin` |
| `read_blocklist` | yes | yes | | the blocklist feed (`BlocklistReader` service accounts hold only this) |
| `grant_all_scope` | yes | | | setting a CISO profile's scope to `ALL` (`serializers/profile.py`) |

`profiles/test_role_permissions.py` asserts, for nine group combinations (each role, pairs, `Champions`, a country
group, none), that every permission answers like the check in the last column. The two can drift apart only by
failing that test, until the checks are switched over.

## Differences that step 3 must decide, not copy

Found while mapping; `user.has_perm` is **not** a drop-in for these, because Django answers yes for any active superuser (even `get_group_permissions()` expands to everything for one, so `HasPerm` queries the groups directly):

- `IsAdminOrCERT` and the AI model checks refuse a superuser who is not in the group (the AI card says so on purpose,
  Ruling F14); `StatsReadPermission` and `is_elevated` let staff or superusers through.
- `SUBMISSION_ELEVATED_GROUPS` was a setting, but it was hard-coded in `settings.py` (not read from `settings.json`), so
  it could not be overridden without rebuilding the image. Retired in step 3: the permissions now carry it, and an
  administrator can change a role's permissions in the Django admin.
- `IsInvestigator` lives in `api/views/investigations.py` and other views import it from there.
- The UI reads group names too (`ProtectedRoute`, `ScopePicker`, the AI model card, the investigation drawer).
- Per the board card, about 51 tests in 12 files assert on group names; I did not recount.

## Steps

1. **Done:** declare the permissions, map the roles, pin each to its check with a test (this page).
2. **Done:** one `HasPerm` DRF class (`api/permissions/has_perm.py`) asks the user's groups for the permission; a superuser outside the role group is refused, as before, and `allow_staff` keeps the dashboard's rule. Six classes now use it: `IsAdminOrCERT`, `IsCaseEditor`, `IsInvestigator` (and `user_is_investigator`), `IsAdmin`, `IsAdminOrCISO`, `StatsReadPermission`. `api/tests/test_has_perm.py` is a table of who gets in, for each role, superusers, staff, anonymous and inactive users. Class names did not change, so no view did either. An inactive user is now refused by the check itself (login already refused them).
2b. **Done: the blocklist feed has its own service role.** The Celery worker is not a role: it is trusted code with
   direct database access and never goes through an API check; its protection is the network tiers, the service
   credentials and the container hardening. What needs least privilege is anything that calls the API with a token.
   The feeder already had it (`create_service_token feeder`: user `svc-feeder`, a group named after its config scope).
   The blocklist feed used to need an Admin or CERT token, so a leaked feed token could change settings. It now needs
   `read_blocklist`: `create_service_token blocklist` makes `svc-blocklist` in the new `BlocklistReader` group, which holds
   only that (migration `profiles` 0017; the group is reserved against LDAP). Admin and CERT keep it, so existing tokens
   still work. A `submit_cases` permission was planned and dropped: the submit endpoints only need a login, so an account
   with no groups already can submit and do nothing else. The Cortex webhook is a bearer secret with no user and stays as it is.
3. **Done: the data-scoping checks.** Submission access (`api/permissions/submissions.py`, `scoped_case_queryset`) uses
   `view_all_submissions` (CERT, Admin) and `view_scoped_submissions` (CISO); the dashboard uses `dashboard_all_scopes`
   (plus the explicit superuser rule) and `view_scoped_submissions` for a CISO's own scope; setting a CISO profile's scope
   to `ALL` needs the new `grant_all_scope` permission (Admin; migration `profiles` 0018). `role_permission_codes(user)`
   reads a user's codes in one query. `api/tests/test_scope_roles_contract.py` pins who sees which submissions and scopes
   for ten kinds of user (plain, Admin, CERT, CERT+CISO, CISO with scope `EMEA`, `ALL`, unset or no profile, blocklist
   service account, superuser); it was written and run green on the group-name code before the switch.
   **Left as groups on purpose:** `ProfileService.is_ciso` and `home.py` (`is_ciso`, `is_cert`) say which profile model
   and which home-page persona a user has, and the CISO group is itself granted from the `CISOProfile` row, so asking for
   a permission there would be circular; `tasp/services/challenge.py` picks the mailing list for challenges (CERT);
   `api/views/config.py` and the country and region groups are scope data.
4. **Done: the UI asks for permissions.** `/auth/me` and the login response carry `permissions` (the codes the user's
   groups hold, sorted) next to `groups`. The UI has `can(me, "edit_case")` (`src/api/permissions.ts`) and
   `ProtectedRoute requirePerm`. Switched: the Investigation and Settings routes, the nav and role-gated pages
   (`investigate`), Settings and the feeder-health badge (`manage_settings`), case editing (`edit_case`), the CISO scope
   dialog's "ALL" option (`grant_all_scope`), the AI model tile and settings section (`manage_ai_model`) and the
   "CISO with no scope yet" prompt (`view_scoped_submissions` without `view_all_submissions`).
   **Still read from groups, on purpose:** who is "a CISO" for the Home persona and the Profile page, and the role badge in
   the nav. They are identity and display. `ProfilePage.isElevated` is `CISO || CERT` and leaves Admin out; it looks
   like an oversight, but it is unchanged here. A new UI against an old backend sees no `permissions`, so elevated
   menus stay hidden until both are updated and the user reloads: ship them together.
5. Per-object rules for the CISO and champion scope stay in `scoped_case_queryset`; storing the CISO scope as text
   is a separate change.
