"""merge_duplicate_users: one account per person, with nothing lost, nothing deleted, and nothing changed unless asked."""
import csv
import io
import json
import os
import tempfile
from unittest.mock import patch

from django.contrib.auth.models import Group, User
from django.core.management import call_command
from django.db import IntegrityError
from django.test import TestCase
from knox.models import AuthToken
from rest_framework import exceptions

from case_handler.models import Case, CaseComment
from dashboard.models import UserCasesMonthlyStats
from profiles import user_merge
from profiles.models import CISOProfile, UserProfile
from settings.models import AllowListDomain

ALIASES = {"corp.com.au": "au.corp.example"}


class MergeCase(TestCase):
    def setUp(self):
        patcher = patch("settings.config.get_section", return_value={"domain_aliases": ALIASES})
        patcher.start()
        self.addCleanup(patcher.stop)

    def sso(self, empid="E12345", email="tom.mehan@au.corp.example", **kw):
        return User.objects.create_user(empid, email, "x", **kw)

    def feeder(self, address="Tom.Mehan@corp.com.au", **kw):
        return User.objects.create_user(address, address, "x", **kw)

    def pair(self):
        return self.sso(), self.feeder()

    def case(self, user):
        return Case.objects.create(status="Finalized", description="", reporter=user)

    def run_merge(self, apply=False, **kw):
        return user_merge.merge_all(apply=apply, **kw)

    @staticmethod
    def statuses(rows):
        return {r["status"] for r in rows}


class PairingTest(MergeCase):
    def test_the_same_person_on_two_domains_is_one_pair_with_the_sso_account_as_canonical(self):
        sso, old = self.pair()
        groups = user_merge.find_duplicate_groups()
        self.assertEqual(len(groups), 1)
        self.assertEqual((groups[0].canonical, groups[0].secondary, groups[0].skip), (sso, old, None))

    def test_different_people_are_not_paired(self):
        self.sso()
        self.feeder("tim.mehan@corp.com.au")
        self.assertEqual(user_merge.find_duplicate_groups(), [])

    def test_inactive_accounts_and_accounts_without_an_address_are_ignored(self):
        self.sso()
        self.feeder(is_active=False)
        User.objects.create_user("E777", "", "x")
        User.objects.create_user("E778", "", "x")
        self.assertEqual(user_merge.find_duplicate_groups(), [])

    def test_two_feeder_accounts_make_the_one_on_the_canonical_address_canonical(self):
        old = self.feeder("tom.mehan@corp.com.au")
        new = self.feeder("tom.mehan@au.corp.example")
        group = user_merge.find_duplicate_groups()[0]
        self.assertEqual((group.canonical, group.secondary), (new, old))

    def test_three_accounts_two_sso_accounts_or_two_alike_accounts_are_left_for_a_person(self):
        a, b = self.sso("E1", "x@au.corp.example"), self.sso("E2", "x@au.corp.example")
        self.assertIn("more than one", user_merge.find_duplicate_groups()[0].skip)
        User.objects.all().delete()
        self.sso("E1", "x@au.corp.example"), self.feeder("x@corp.com.au"), self.feeder("X@AU.corp.example")
        self.assertIn("three or more", user_merge.find_duplicate_groups()[0].skip)
        User.objects.all().delete()
        self.feeder("y@au.corp.example"), self.feeder("Y@au.corp.example")  # username is unique case-insensitively on MariaDB, not here
        groups = user_merge.find_duplicate_groups()
        self.assertTrue(groups and groups[0].skip)
        self.assertEqual((a.pk is not None, b.pk is not None), (True, True))

    def test_a_privileged_secondary_is_left_for_a_person(self):
        self.sso()
        self.feeder(is_superuser=True, is_staff=True)
        self.assertIn("privileged", user_merge.find_duplicate_groups()[0].skip)


class DryRunTest(MergeCase):
    def snapshot(self):
        return {"users": list(User.objects.order_by("pk").values_list("pk", "is_active")),
                "cases": list(Case.objects.order_by("pk").values_list("pk", "reporter_id")),
                "stats": list(UserCasesMonthlyStats.objects.order_by("pk").values_list("pk", "user_id", "total_cases")),
                "profiles": list(UserProfile.objects.order_by("pk").values_list("pk", "user_id"))}

    def test_a_dry_run_changes_nothing_and_says_what_it_would_do(self):
        sso, old = self.pair()
        self.case(old), self.case(old)
        UserCasesMonthlyStats.objects.create(user=old, month="12", year="2026", total_cases=3)
        UserProfile.objects.create(user=old, function="f", gbu="g", country="AU", region="APAC")
        before = self.snapshot()
        rows = self.run_merge(apply=False)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.statuses(rows), {"planned"})
        moved = {r["action"]: r["count"] for r in rows}
        self.assertEqual(moved["move case_handler.Case.reporter"], 2)
        self.assertIn("move profile", " ".join(moved))

    def test_the_command_is_a_dry_run_unless_apply_is_given(self):
        sso, old = self.pair()
        self.case(old)
        out = io.StringIO()
        call_command("merge_duplicate_users", stdout=out)
        self.assertEqual(Case.objects.get().reporter, old)
        self.assertIn("dry run", out.getvalue().lower())
        self.assertIn("tom.mehan@au.corp.example", out.getvalue())
        call_command("merge_duplicate_users", "--apply", stdout=io.StringIO())
        self.assertEqual(Case.objects.get().reporter, sso)


class ApplyTest(MergeCase):
    def test_everything_the_secondary_owned_moves_and_it_is_deactivated_not_deleted(self):
        sso, old = self.pair()
        for _ in range(3):
            self.case(old)
        case = self.case(sso)
        CaseComment.objects.create(case=case, author=old, body="x") if hasattr(CaseComment, "body") else None
        AllowListDomain.objects.create(domain=self._domain("x.example"), user=old)
        rows = self.run_merge(apply=True)
        self.assertEqual(self.statuses(rows), {"applied"})
        self.assertEqual(Case.objects.filter(reporter=sso).count(), 4)
        self.assertEqual(Case.objects.filter(reporter=old).count(), 0)
        self.assertEqual(AllowListDomain.objects.get().user, sso)
        old.refresh_from_db(), sso.refresh_from_db()
        self.assertEqual((old.is_active, sso.is_active), (False, True))
        self.assertEqual((old.username, old.email), ("Tom.Mehan@corp.com.au", "Tom.Mehan@corp.com.au"))  # kept, so it can be traced

    @staticmethod
    def _domain(value):
        from domain_process.models import Domain
        return Domain.objects.create(value=value)

    def test_running_it_twice_changes_nothing_the_second_time(self):
        self.pair()
        self.run_merge(apply=True)
        self.assertEqual(self.run_merge(apply=True), [])
        self.assertEqual(self.run_merge(apply=False), [])

    def test_the_stats_of_a_month_are_added_up_and_the_other_months_are_moved(self):
        sso, old = self.pair()
        UserCasesMonthlyStats.objects.create(user=sso, month="12", year="2026", total_cases=5, safe_cases=3, dangerous_cases=1)
        UserCasesMonthlyStats.objects.create(user=old, month="12", year="2026", total_cases=3, safe_cases=2, challenged_cases=1)
        UserCasesMonthlyStats.objects.create(user=old, month="11", year="2026", total_cases=2)
        self.run_merge(apply=True)
        rows = {(r.year, r.month): r for r in UserCasesMonthlyStats.objects.filter(user=sso)}
        self.assertEqual(len(rows), 2)
        dec = rows[("2026", "12")]
        self.assertEqual((dec.total_cases, dec.safe_cases, dec.dangerous_cases, dec.challenged_cases), (8, 5, 1, 1))
        self.assertEqual(rows[("2026", "11")].total_cases, 2)
        self.assertFalse(UserCasesMonthlyStats.objects.filter(user=old).exists())

    def test_two_profiles_keep_the_canonical_values_and_fill_its_blanks(self):
        sso, old = self.pair()
        UserProfile.objects.create(user=sso, function="Analyst", gbu="", country="", region="APAC")
        UserProfile.objects.create(user=old, function="Other", gbu="GBU1", country="AU", region="EMEA")
        rows = self.run_merge(apply=True)
        p = UserProfile.objects.get(user=sso)
        self.assertEqual((p.function, p.gbu, p.country, p.region), ("Analyst", "GBU1", "AU", "APAC"))
        self.assertFalse(UserProfile.objects.filter(user=old).exists())
        text = " ".join(r["detail"] for r in rows if "profile" in r["action"])
        self.assertIn("Other", text)  # the dropped value is in the report

    def test_a_profile_only_the_secondary_has_is_moved(self):
        sso, old = self.pair()
        UserProfile.objects.create(user=old, function="f", gbu="g", country="AU", region="APAC")
        CISOProfile.objects.create(user=old, function="f", gbu="g", country="AU", region="APAC")
        self.run_merge(apply=True)
        self.assertEqual(UserProfile.objects.get().user, sso)
        self.assertEqual(CISOProfile.objects.get().user, sso)

    def test_ordinary_groups_are_added_and_the_reserved_role_groups_are_never_carried_over(self):
        sso, old = self.pair()
        for name in ("AU", "APAC", "Admin", "CERT", "CISO", "Champions", "BlocklistReader"):
            old.groups.add(Group.objects.get_or_create(name=name)[0])
        sso.groups.add(Group.objects.get_or_create(name="CISO")[0])
        rows = self.run_merge(apply=True)
        self.assertEqual(set(sso.groups.values_list("name", flat=True)), {"AU", "APAC", "CISO"})
        left = " ".join(r["detail"] for r in rows if r["action"] == "groups left out")
        for name in ("Admin", "CERT", "Champions", "BlocklistReader"):
            self.assertIn(name, left)

    def test_direct_permissions_of_the_secondary_are_listed_not_carried_over(self):
        from django.contrib.auth.models import Permission
        sso, old = self.pair()
        old.user_permissions.add(Permission.objects.first())
        rows = self.run_merge(apply=True)
        self.assertEqual(sso.user_permissions.count(), 0)
        self.assertTrue(any(r["action"] == "permissions left out" for r in rows))

    def test_tokens_stay_on_the_secondary_and_stop_working_with_it(self):
        sso, old = self.pair()
        instance, token = AuthToken.objects.create(old)
        self.run_merge(apply=True)
        self.assertEqual(AuthToken.objects.filter(user=old).count(), 1)
        from knox.auth import TokenAuthentication
        with self.assertRaises(exceptions.AuthenticationFailed):
            TokenAuthentication().authenticate_credentials(token.encode())

    def test_a_conflict_nobody_planned_for_rolls_that_pair_back_and_is_reported_not_hidden(self):
        sso, old = self.pair()
        self.case(old)
        other_old = self.feeder("ann.lee@corp.com.au")
        other_sso = self.sso("E2", "ann.lee@au.corp.example")
        self.case(other_old)

        def late_failure(ctx):  # after the relations have moved, so that only a rollback can put them back
            if ctx["secondary"].pk == old.pk:
                raise IntegrityError("duplicate key")
            return user_merge._deactivate_step(ctx)

        with patch.object(user_merge, "STEPS", (user_merge._relations_step, late_failure)):
            rows = self.run_merge(apply=True)
        self.assertIn("failed", self.statuses(rows))
        self.assertEqual(Case.objects.filter(reporter=old).count(), 1)  # moved, then rolled back
        self.assertEqual(Case.objects.filter(reporter=sso).count(), 0)
        old.refresh_from_db()
        self.assertTrue(old.is_active)
        self.assertEqual(Case.objects.filter(reporter=other_sso).count(), 1)  # the other pair still merged
        self.assertFalse(User.objects.get(pk=other_old.pk).is_active)

    def test_nothing_is_merged_for_a_skipped_group(self):
        self.sso("E1", "x@au.corp.example"), self.sso("E2", "x@au.corp.example")
        rows = self.run_merge(apply=True)
        self.assertEqual(self.statuses(rows), {"skipped"})
        self.assertEqual(User.objects.filter(is_active=True).count(), 2)


class FilterAndReportTest(MergeCase):
    def test_identity_and_limit_narrow_what_is_done(self):
        for name in ("ann", "bob", "cat"):
            self.sso(f"E-{name}", f"{name}@au.corp.example")
            self.feeder(f"{name}@corp.com.au")
        self.run_merge(apply=True, identity="Bob@corp.com.au")
        self.assertEqual(User.objects.filter(is_active=False).count(), 1)
        self.run_merge(apply=True, limit=1)
        self.assertEqual(User.objects.filter(is_active=False).count(), 2)

    def test_the_report_is_written_as_json_or_csv(self):
        sso, old = self.pair()
        self.case(old)
        with tempfile.TemporaryDirectory() as d:
            call_command("merge_duplicate_users", "--report", os.path.join(d, "r.json"), stdout=io.StringIO())
            data = json.load(open(os.path.join(d, "r.json")))
            self.assertTrue(data and {"pair", "identity", "canonical", "secondary", "action", "detail", "count", "status"} <= set(data[0]))
            call_command("merge_duplicate_users", "--apply", "--report", os.path.join(d, "r.csv"), stdout=io.StringIO())
            rows = list(csv.DictReader(open(os.path.join(d, "r.csv"))))
            self.assertTrue(rows and rows[0]["status"] == "applied")

    def test_apply_and_dry_run_together_are_refused(self):
        from django.core.management.base import CommandError
        with self.assertRaises(CommandError):
            call_command("merge_duplicate_users", "--apply", "--dry-run", stdout=io.StringIO())


class DirectoryCheckTest(MergeCase):
    def merge(self, uids):
        with patch("profiles.user_merge.Ldap.directory_uids", return_value=uids):
            return self.run_merge(apply=True, check_directory=True)

    def test_a_directory_uid_that_differs_from_the_canonical_username_stops_the_merge(self):
        sso, old = self.pair()
        rows = self.merge(["E99999"])
        self.assertEqual(self.statuses(rows), {"skipped"})
        self.assertTrue(User.objects.get(pk=old.pk).is_active)
        self.assertIn("E99999", " ".join(r["detail"] for r in rows))

    def test_a_matching_uid_lets_it_through(self):
        self.pair()
        self.assertEqual(self.statuses(self.merge(["e12345"])), {"applied"})

    def test_no_entry_or_no_directory_is_noted_and_does_not_stop_the_merge(self):
        for uids in ([], None):
            with self.subTest(uids=uids):
                User.objects.all().delete()
                self.pair()
                rows = self.merge(uids)
                self.assertEqual(self.statuses(rows), {"applied"})
                self.assertTrue(any(r["action"] == "directory check" for r in rows))


class RelationCoverageTest(MergeCase):
    def test_every_relation_to_a_user_is_either_handled_explicitly_or_safe_to_move(self):
        """A model that gains a user key with a uniqueness rule must be handled on purpose, not guessed at."""
        unhandled = [f"{m._meta.label}.{f}" for m, f in user_merge.relations_needing_a_decision()]
        self.assertEqual(unhandled, [], "handle these in profiles/user_merge.py (or add them to the moved set if a plain move is right)")

    def test_the_explicitly_handled_relations_exist(self):
        labels = {m._meta.label for m, _ in user_merge.special_relations()}
        self.assertEqual(labels, {"profiles.UserProfile", "profiles.CISOProfile", "profiles.UserReportTemplate", "dashboard.UserCasesMonthlyStats", "knox.AuthToken"})
