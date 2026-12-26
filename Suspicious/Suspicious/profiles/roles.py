"""The platform's permissions and which role group holds each one.

Today every access check asks "is the user in group X?" with the group names written out in about twenty places. This
module is step 1 of replacing that: one permission per action, and the roles as groups of permissions. Nothing reads
these permissions yet; ``profiles/test_role_permissions.py`` pins each one to the check it will replace, so the
two cannot drift apart until the checks are switched over, file by file.

Roles are the groups ``Admin``, ``CERT`` and ``CISO``, and ``BlocklistReader`` for a service account. Other groups (a country code, a region) only scope data and
carry no permission. The permission codes are declared on ``profiles.Access`` (an unmanaged model: no table).
"""
from __future__ import annotations

# (codename, label). Group sets are in ROLE_PERMISSIONS below.
PERMISSIONS: tuple[tuple[str, str], ...] = (
    ("investigate", "Open the investigation tools (case list, lookup, reports)"),
    ("edit_case", "Edit case details"),
    ("manage_settings", "Change platform settings, lists and connectors"),
    ("view_stats", "Read the dashboard and statistics"),
    ("dashboard_all_scopes", "Pick any country or region on the dashboard and see reporter names"),
    ("view_all_submissions", "Open every submission, not only one's own or one's scope"),
    ("view_scoped_submissions", "Open the submissions inside one's own scope"),
    ("view_ai_model", "Read the AI model card"),
    ("manage_ai_model", "Retrain, shadow, promote and roll back the AI model"),
    ("read_blocklist", "Read the blocklist feed (confirmed phishing indicators for proxies, DNS and firewalls)"),
    ("grant_all_scope", 'Set a CISO profile\'s scope to "ALL" (no restriction)'),
    ("manage_workflows", "Edit and publish analysis workflows"),
    ("manage_feeder", "Configure the email feeder and its mailboxes"),
)

ROLE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "Admin": (
        "investigate", "edit_case", "manage_settings", "view_stats", "dashboard_all_scopes",
        "view_all_submissions", "view_ai_model", "manage_ai_model", "read_blocklist", "grant_all_scope",
        "manage_workflows", "manage_feeder",
    ),
    "CERT": (
        "investigate", "edit_case", "manage_settings", "view_stats", "dashboard_all_scopes", "view_all_submissions",
        "read_blocklist", "manage_workflows",
    ),
    "CISO": ("investigate", "view_stats", "view_scoped_submissions", "view_ai_model"),
    # A service account that polls the blocklist feed, and nothing else.
    "BlocklistReader": ("read_blocklist",),
}

APP_LABEL = "profiles"


def sync_role_permissions() -> int:
    """Create the role groups if missing and give each its permissions. Idempotent; never removes a permission an
    administrator added to a group by hand. Returns the number of permissions newly granted."""
    from django.contrib.auth.models import Group, Permission

    granted = 0
    for role, codes in ROLE_PERMISSIONS.items():
        group, _ = Group.objects.get_or_create(name=role)
        have = set(group.permissions.filter(content_type__app_label=APP_LABEL).values_list("codename", flat=True))
        missing = [c for c in codes if c not in have]
        if missing:
            group.permissions.add(*Permission.objects.filter(content_type__app_label=APP_LABEL, codename__in=missing))
            granted += len(missing)
    return granted


def has_role_permission(user, code: str) -> bool:
    """True when one of the user's groups holds ``profiles.<code>``.

    Asks the groups directly, on purpose: Django's ``user.has_perm`` and even ``get_group_permissions()`` answer yes
    for every active superuser, but several checks refuse a superuser who is not in the role group. A permission given
    to the user directly does not count either, and an inactive user holds none.
    """
    if not (user and user.is_authenticated and user.is_active):
        return False
    return user.groups.filter(permissions__content_type__app_label=APP_LABEL, permissions__codename=code).exists()


def role_permission_codes(user) -> frozenset[str]:
    """The ``profiles`` permission codes the user's groups hold, in one query. Same rules as ``has_role_permission``."""
    if not (user and user.is_authenticated and user.is_active):
        return frozenset()
    codes = frozenset(
        user.groups.filter(permissions__content_type__app_label=APP_LABEL).values_list("permissions__codename", flat=True)
    )
    # what a superuser has without any group: the feeder (api.permissions.feeder), and the sign-in settings, which
    # nobody else gets (api.views.sign_in)
    return codes | {"manage_feeder", "manage_sign_in"} if user.is_superuser else codes
