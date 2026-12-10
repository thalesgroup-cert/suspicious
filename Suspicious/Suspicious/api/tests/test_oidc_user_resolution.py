"""SSO login resolves the person by address, through the domain aliases, and survives two accounts with one address."""
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase

from api.views.oidc import _get_or_create_user

ALIASES = {"corp.com.au": "au.corp.example"}


class OidcResolutionTest(TestCase):
    def setUp(self):
        patcher = patch("settings.config.get_section", return_value={"domain_aliases": ALIASES})
        patcher.start()
        self.addCleanup(patcher.stop)

    def claims(self, **over):
        return {"preferred_username": "E12345", "given_name": "Tom", "family_name": "Mehan", **over}

    def test_a_first_login_makes_an_account_with_the_employee_id_and_the_canonical_address(self):
        user = _get_or_create_user(self.claims(), " Tom.Mehan@AU.corp.example ")
        self.assertEqual((user.username, user.email, user.first_name), ("E12345", "tom.mehan@au.corp.example", "Tom"))

    def test_a_login_with_an_alias_address_finds_the_same_account(self):
        first = _get_or_create_user(self.claims(), "tom.mehan@au.corp.example")
        again = _get_or_create_user(self.claims(), "Tom.Mehan@corp.com.au")
        self.assertEqual((again, User.objects.count()), (first, 1))

    def test_a_first_login_with_an_alias_address_stores_the_canonical_one(self):
        user = _get_or_create_user(self.claims(), "Tom.Mehan@corp.com.au")
        self.assertEqual(user.email, "tom.mehan@au.corp.example")

    def test_an_account_the_feeder_made_first_is_reused(self):
        feeder = User.objects.create_user("tom.mehan@au.corp.example", "tom.mehan@au.corp.example", "x")
        self.assertEqual(_get_or_create_user(self.claims(), "tom.mehan@au.corp.example"), feeder)

    def test_names_are_refreshed_on_every_login(self):
        _get_or_create_user(self.claims(), "tom.mehan@au.corp.example")
        user = _get_or_create_user(self.claims(given_name="Thomas"), "tom.mehan@au.corp.example")
        self.assertEqual(user.first_name, "Thomas")

    def test_two_accounts_with_one_address_no_longer_stop_the_login(self):
        a = User.objects.create_user("E1", "dup@au.corp.example", "x")
        User.objects.create_user("dup@au.corp.example", "dup@au.corp.example", "x")
        with self.assertLogs("profiles.email_identity", level="WARNING"):
            user = _get_or_create_user(self.claims(preferred_username="E1"), "dup@au.corp.example")
        self.assertEqual(user, a)
