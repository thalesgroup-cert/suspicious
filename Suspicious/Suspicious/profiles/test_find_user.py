"""find_user: the one lookup of a person by address, used by SSO login and by the feeder."""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from profiles.email_identity import find_user

ALIASES = {"meridiangroup.com.au": "au.meridiangroup.com"}


def make(username, email, active=True, days_old=0):
    u = User.objects.create_user(username, email, "x", is_active=active)
    User.objects.filter(pk=u.pk).update(date_joined=timezone.now() - timedelta(days=days_old))
    return User.objects.get(pk=u.pk)


class FindUserTest(TestCase):
    def setUp(self):
        patcher = patch("settings.config.get_section", return_value={"domain_aliases": ALIASES})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_an_sso_account_named_by_an_employee_id_is_found_by_its_address_in_any_case(self):
        sso = make("E12345", "tom.mehan@au.meridiangroup.com")
        self.assertEqual(find_user("Tom.Mehan@AU.MeridianGroup.com"), sso)

    def test_an_address_on_an_alias_domain_finds_the_account_of_the_canonical_address(self):
        sso = make("E12345", "tom.mehan@au.meridiangroup.com")
        self.assertEqual(find_user("Tom.Mehan@meridiangroup.com.au"), sso)

    def test_an_account_that_exists_only_under_the_alias_address_is_still_found(self):
        old = make("tom.mehan@meridiangroup.com.au", "tom.mehan@meridiangroup.com.au")
        self.assertEqual(find_user("Tom.Mehan@meridiangroup.com.au"), old)

    def test_the_canonical_account_wins_over_an_old_alias_account(self):
        make("tom.mehan@meridiangroup.com.au", "tom.mehan@meridiangroup.com.au", days_old=30)
        sso = make("E12345", "tom.mehan@au.meridiangroup.com", days_old=10)
        self.assertEqual(find_user("tom.mehan@meridiangroup.com.au"), sso)

    def test_the_username_is_tried_when_the_email_is_empty(self):
        u = make("ann.lee@au.meridiangroup.com", "")
        self.assertEqual(find_user("Ann.Lee@au.meridiangroup.com"), u)

    def test_an_account_named_by_the_canonical_address_with_no_email_is_found_from_an_alias_address(self):
        u = make("tom.mehan@au.meridiangroup.com", "")
        self.assertEqual(find_user("Tom.Mehan@meridiangroup.com.au"), u)

    def test_an_active_account_wins_and_then_the_older_one(self):
        make("E1", "dup@x.example", active=False, days_old=50)
        newer = make("E2", "dup@x.example", days_old=1)
        older = make("E3", "dup@x.example", days_old=20)
        self.assertEqual(find_user("dup@x.example"), older)
        self.assertNotEqual(find_user("dup@x.example"), newer)

    def test_two_accounts_for_one_address_are_logged_not_raised(self):
        make("E2", "dup@x.example")
        make("E3", "dup@x.example")
        with self.assertLogs("profiles.email_identity", level="WARNING") as logs:
            self.assertIsNotNone(find_user("dup@x.example"))
        self.assertTrue(any("merge_duplicate_users" in line for line in logs.output))

    def test_an_account_that_is_only_inactive_is_still_found_so_cases_keep_their_reporter(self):
        gone = make("E9", "left@x.example", active=False)
        self.assertEqual(find_user("left@x.example"), gone)

    def test_another_person_is_not_found(self):
        make("E12345", "tom.mehan@au.meridiangroup.com")
        self.assertIsNone(find_user("tim.mehan@meridiangroup.com.au"))

    def test_nothing_to_look_for_gives_none(self):
        make("E12345", "tom@x.example")
        for value in ("", None, "   "):
            with self.subTest(value=value):
                self.assertIsNone(find_user(value))
