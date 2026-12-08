"""Who sees which submissions and dashboard scopes, for each kind of user. These answers were pinned on the group-name
checks before they were switched to permissions: a change here is a change in who can see what."""
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from rest_framework import serializers

from api.permissions.dashboard_scope import is_elevated, scope_options
from api.permissions.submissions import (
    can_challenge_submission,
    has_elevated_view,
    submission_list_queryset,
    submission_queryset,
    user_has_submission_elevated_access,
)
from api.serializers.profile import CISOProfileSerializer
from case_handler.models import Case
from profiles.models import CISOProfile
from profiles.profiles_utils.scope import scoped_case_queryset

User = get_user_model()


def _group(user, *names):
    for name in names:
        user.groups.add(Group.objects.get_or_create(name=name)[0])


class ScopeContractTest(TestCase):
    def setUp(self):
        self.rep_in = User.objects.create_user("rep-in", password="x")
        _group(self.rep_in, "EMEA")
        self.rep_out = User.objects.create_user("rep-out", password="x")
        _group(self.rep_out, "APAC")
        self.users = {}

        def add(key, groups=(), scope=None, profile=False, **flags):
            user = User.objects.create_user(key, f"{key}@meridian.example", "x", **flags)
            _group(user, *groups)
            if profile:  # the CISOProfile signal also grants the CISO group
                CISOProfile.objects.create(user=user, region="EMEA", country="FR", gbu="MG", scope=scope or "")
            self.users[key] = user
            return user

        add("plain")
        add("admin", ["Admin"])
        add("cert", ["CERT"])
        add("ciso-emea", ["EMEA"], scope="EMEA", profile=True)
        add("ciso-all", scope="ALL", profile=True)
        add("ciso-unset", scope="Not defined", profile=True)
        add("ciso-noprofile", ["CISO"])
        add("blocklist", ["BlocklistReader"])
        add("superuser", is_superuser=True)
        add("cert-ciso", ["CERT", "CISO"])
        self.own = {k: Case.objects.create(description="", reporter=u) for k, u in self.users.items()}
        self.c_in = Case.objects.create(description="", reporter=self.rep_in)
        self.c_out = Case.objects.create(description="", reporter=self.rep_out)

    def ids(self, queryset):
        return set(queryset.values_list("pk", flat=True))

    def test_submission_queryset(self):
        everyone = {*(c.pk for c in self.own.values()), self.c_in.pk, self.c_out.pk}
        expected = {
            "plain": "own", "blocklist": "own", "superuser": "own", "ciso-unset": "own", "ciso-noprofile": "own",
            "admin": "all", "cert": "all", "cert-ciso": "all", "ciso-all": "all",
            "ciso-emea": "own+in",
        }
        for key, user in self.users.items():
            want = {"own": {self.own[key].pk}, "all": everyone,
                    "own+in": {self.own[key].pk, self.c_in.pk}}[expected[key]]
            with self.subTest(user=key):
                self.assertEqual(self.ids(submission_queryset(Case.objects.all(), user)), want)

    def test_submission_list_queryset_only_widens_for_cert_and_admin(self):
        everyone = {*(c.pk for c in self.own.values()), self.c_in.pk, self.c_out.pk}
        for key, user in self.users.items():
            want = everyone if key in ("admin", "cert", "cert-ciso") else {self.own[key].pk}
            with self.subTest(user=key):
                self.assertEqual(self.ids(submission_list_queryset(Case.objects.all(), user)), want)

    def test_elevated_access_is_cert_admin_or_ciso(self):
        elevated = {"admin", "cert", "cert-ciso", "ciso-emea", "ciso-all", "ciso-unset", "ciso-noprofile"}
        for key, user in self.users.items():
            with self.subTest(user=key):
                self.assertEqual(user_has_submission_elevated_access(user), key in elevated)

    def test_analyst_extras_on_someone_elses_case_and_on_ones_own(self):
        elevated = {"admin", "cert", "cert-ciso", "ciso-emea", "ciso-all", "ciso-unset", "ciso-noprofile"}
        for key, user in self.users.items():
            with self.subTest(user=key, case="other"):
                self.assertEqual(has_elevated_view(user, self.c_out), key in elevated)
            with self.subTest(user=key, case="own"):
                self.assertEqual(has_elevated_view(user, self.own[key]), key in {"admin", "cert", "cert-ciso"})

    def test_challenging_for_someone_else_needs_a_ciso_scope(self):
        for key, user in self.users.items():
            with self.subTest(user=key, case="own"):
                self.assertTrue(can_challenge_submission(user, self.own[key]))
            with self.subTest(user=key, case="in scope"):
                self.assertEqual(can_challenge_submission(user, self.c_in), key in {"ciso-emea", "ciso-all", "cert-ciso"})
            with self.subTest(user=key, case="out of scope"):
                # a CERT who also holds the CISO group is unrestricted: the CERT rule comes first
                self.assertEqual(can_challenge_submission(user, self.c_out), key in {"ciso-all", "cert-ciso"})

    def test_scoped_case_queryset(self):
        everyone = {*(c.pk for c in self.own.values()), self.c_in.pk, self.c_out.pk}
        # the EMEA CISO is in the EMEA group themselves, so their own case is in scope too
        expected = {"ciso-emea": {self.c_in.pk, self.own["ciso-emea"].pk}, "ciso-unset": set(), "ciso-noprofile": set()}
        for key, user in self.users.items():
            with self.subTest(user=key):
                self.assertEqual(self.ids(scoped_case_queryset(Case.objects.all(), user)), expected.get(key, everyone))

    def test_dashboard_elevation_and_own_scope(self):
        for key, user in self.users.items():
            with self.subTest(user=key, what="elevated"):
                self.assertEqual(is_elevated(user), key in {"admin", "cert", "cert-ciso", "superuser"})
            with self.subTest(user=key, what="own scope"):
                keys = {s.key for s in scope_options(user)[1]}
                self.assertEqual("OWN_SCOPE" in keys, key == "ciso-emea")

    def test_scope_all_on_a_ciso_profile_is_for_admins_only(self):
        for key, user in self.users.items():
            profile = CISOProfile.objects.filter(user=user).first() or CISOProfile.objects.create(user=user, scope="")
            with self.subTest(user=key):
                serializer = CISOProfileSerializer(instance=profile)
                if key == "admin":
                    self.assertEqual(serializer.validate_scope("ALL"), "ALL")
                else:
                    with self.assertRaises(serializers.ValidationError):
                        serializer.validate_scope("ALL")
