"""Step 1 of replacing group-name checks with permissions: every permission must answer exactly like the check it will
replace, for every role group. Remove a line here when its check is switched to the permission."""
from types import SimpleNamespace

from django.contrib.auth.models import Group, Permission, User
from django.test import TestCase

from api.permissions.ai_model import IsAdmin, IsAdminOrCISO
from api.permissions.dashboard import StatsReadPermission
from api.permissions.dashboard_scope import is_elevated
from api.permissions.settings import IsAdminOrCERT
from api.permissions.submissions import _GLOBAL_GROUPS, user_has_submission_elevated_access
from api.submissions.constants import SUBMISSION_ELEVATED_GROUPS
from api.views.investigations import IsCaseEditor, IsInvestigator, user_is_investigator
from profiles.roles import APP_LABEL, PERMISSIONS, ROLE_PERMISSIONS, sync_role_permissions

# Every combination a user can be in today: the three roles, together or alone, the legacy "Champions" group, a
# country group (scope only) and no group at all.
GROUP_SETS = [(), ("Admin",), ("CERT",), ("CISO",), ("Admin", "CISO"), ("CERT", "CISO"), ("Champions",), ("FR",), ("CERT", "FR")]


def _request(user):
    return SimpleNamespace(user=user)


def _has(user, code):
    return User.objects.get(pk=user.pk).has_perm(f"{APP_LABEL}.{code}")  # a fresh object: permissions are cached per instance


class ParityTest(TestCase):
    def setUp(self):
        self.users = []
        for i, names in enumerate(GROUP_SETS):
            user = User.objects.create_user(f"u{i}", f"u{i}@meridian.example", "x")
            user.groups.set([Group.objects.get_or_create(name=n)[0] for n in names])
            self.users.append((names, user))

    def check(self, code, old):
        for names, user in self.users:
            with self.subTest(permission=code, groups=names):
                self.assertEqual(_has(user, code), bool(old(user)))

    def test_each_permission_answers_like_its_check(self):
        self.check("manage_settings", lambda u: IsAdminOrCERT().has_permission(_request(u), None))
        self.check("edit_case", lambda u: IsCaseEditor().has_permission(_request(u), None))
        self.check("investigate", lambda u: IsInvestigator().has_permission(_request(u), None))
        self.check("investigate", user_is_investigator)
        self.check("manage_ai_model", lambda u: IsAdmin().has_permission(_request(u), None))
        self.check("view_ai_model", lambda u: IsAdminOrCISO().has_permission(_request(u), None))
        self.check("view_stats", lambda u: StatsReadPermission().has_permission(_request(u), None))
        self.check("dashboard_all_scopes", is_elevated)
        self.check("view_all_submissions", lambda u: u.groups.filter(name__in=_GLOBAL_GROUPS).exists())
        self.check("view_scoped_submissions", lambda u: u.groups.filter(name="CISO").exists() and "CISO" in SUBMISSION_ELEVATED_GROUPS)

    def test_elevated_submission_access_is_either_submission_permission(self):
        for names, user in self.users:
            with self.subTest(groups=names):
                either = _has(user, "view_all_submissions") or _has(user, "view_scoped_submissions")
                self.assertEqual(either, user_has_submission_elevated_access(user))


class DeclarationTest(TestCase):
    def test_every_granted_permission_is_declared_and_every_declared_one_is_granted(self):
        declared = {code for code, _ in PERMISSIONS}
        granted = {code for codes in ROLE_PERMISSIONS.values() for code in codes}
        self.assertEqual(declared, granted)
        self.assertEqual(Permission.objects.filter(content_type__app_label=APP_LABEL, codename__in=declared).count(), len(declared))

    def test_sync_is_idempotent_and_keeps_a_permission_added_by_hand(self):
        sync_role_permissions()
        self.assertEqual(sync_role_permissions(), 0)
        cert = Group.objects.get(name="CERT")
        extra = Permission.objects.get(content_type__app_label=APP_LABEL, codename="manage_ai_model")
        cert.permissions.add(extra)
        sync_role_permissions()
        self.assertTrue(cert.permissions.filter(pk=extra.pk).exists())

    def test_a_removed_permission_is_given_back_and_a_scope_group_gets_none(self):
        admin = Group.objects.get(name="Admin")
        admin.permissions.clear()
        self.assertEqual(sync_role_permissions(), len(ROLE_PERMISSIONS["Admin"]))
        self.assertEqual(admin.permissions.count(), len(ROLE_PERMISSIONS["Admin"]))
        self.assertEqual(Group.objects.get_or_create(name="FR")[0].permissions.count(), 0)
