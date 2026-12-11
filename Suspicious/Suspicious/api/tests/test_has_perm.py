"""The role checks, written out as a table of who gets in. These are the answers the group-name checks gave before they
were switched to permissions: any change here is a change in who can do what."""
from types import SimpleNamespace

from django.contrib.auth.models import AnonymousUser, Group, User
from django.core.exceptions import ImproperlyConfigured
from django.test import TestCase

from api.permissions.ai_model import IsAdmin, IsAdminOrCISO
from api.permissions.blocklist import CanReadBlocklist
from api.permissions.dashboard import StatsReadPermission
from api.permissions.has_perm import HasPerm
from api.permissions.settings import IsAdminOrCERT
from api.views.investigations import IsCaseEditor, IsInvestigator, user_is_investigator

# check -> the role groups that pass. Staff and superusers are listed separately: only the dashboard lets them in.
TABLE = {
    IsAdminOrCERT: {"Admin", "CERT"},
    IsCaseEditor: {"Admin", "CERT"},
    IsInvestigator: {"Admin", "CERT", "CISO"},
    IsAdmin: {"Admin"},
    IsAdminOrCISO: {"Admin", "CISO"},
    StatsReadPermission: {"Admin", "CERT", "CISO"},
    CanReadBlocklist: {"Admin", "CERT", "BlocklistReader"},
}
ROLES = ("Admin", "CERT", "CISO", "BlocklistReader")


def _allowed(check, user):
    return check().has_permission(SimpleNamespace(user=user), None)


class RoleChecksTest(TestCase):
    def make(self, name, groups=(), **flags):
        user = User.objects.create_user(name, f"{name}@meridian.example", "x", **flags)
        user.groups.set([Group.objects.get_or_create(name=g)[0] for g in groups])
        return User.objects.get(pk=user.pk)

    def test_each_role_passes_exactly_the_checks_it_did_before(self):
        for role in (*ROLES, "Champions", "FR"):
            user = self.make(f"u-{role}", [role])
            for check, groups in TABLE.items():
                with self.subTest(check=check.__name__, role=role):
                    self.assertEqual(_allowed(check, user), role in groups)

    def test_two_roles_pass_if_either_does(self):
        user = self.make("both", ["CISO", "CERT"])
        for check, groups in TABLE.items():
            with self.subTest(check=check.__name__):
                self.assertEqual(_allowed(check, user), bool({"CISO", "CERT"} & groups))

    def test_a_user_with_no_group_passes_nothing(self):
        user = self.make("nobody")
        for check in TABLE:
            with self.subTest(check=check.__name__):
                self.assertFalse(_allowed(check, user))

    def test_a_superuser_without_the_group_is_refused_except_on_the_dashboard(self):
        root = self.make("root", is_superuser=True)
        for check in TABLE:
            with self.subTest(check=check.__name__):
                self.assertEqual(_allowed(check, root), check is StatsReadPermission)

    def test_staff_without_the_group_is_refused_except_on_the_dashboard(self):
        staff = self.make("staff", is_staff=True)
        for check in TABLE:
            with self.subTest(check=check.__name__):
                self.assertEqual(_allowed(check, staff), check is StatsReadPermission)

    def test_anonymous_passes_nothing(self):
        for check in TABLE:
            with self.subTest(check=check.__name__):
                self.assertFalse(_allowed(check, AnonymousUser()))

    def test_an_inactive_user_passes_nothing(self):
        user = self.make("gone", ["Admin"], is_active=False)
        for check in TABLE:
            with self.subTest(check=check.__name__):
                self.assertFalse(_allowed(check, user))

    def test_the_investigator_function_agrees_with_the_class(self):
        for role in (*ROLES, "FR"):
            user = self.make(f"f-{role}", [role])
            self.assertEqual(user_is_investigator(user), role in TABLE[IsInvestigator])


class HasPermTest(TestCase):
    def test_a_permission_added_to_a_group_by_hand_opens_the_check(self):
        from django.contrib.auth.models import Permission

        class NeedsStats(HasPerm):
            perm = "view_stats"

        user = User.objects.create_user("hand", "h@meridian.example", "x")
        group = Group.objects.create(name="Hand")
        group.permissions.add(Permission.objects.get(content_type__app_label="profiles", codename="view_stats"))
        user.groups.add(group)
        self.assertTrue(NeedsStats().has_permission(SimpleNamespace(user=User.objects.get(pk=user.pk)), None))

    def test_a_check_without_a_permission_code_is_a_programming_error(self):
        with self.assertRaises(ImproperlyConfigured):
            HasPerm().has_permission(SimpleNamespace(user=User.objects.create_user("x", "x@x.test", "x")), None)
