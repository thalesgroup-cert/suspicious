"""A reporter on an alias domain is the same person as the SSO account: no second account, no split cases."""
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase

from domain_process.models import Domain
from mail_feeder.minio_submission import minio
from settings.models import WatcherLegitDomain

from .creation import UserCreationService

ALIASES = {"corp.com.au": "au.corp.example"}


class AliasedReporterTest(TestCase):
    def setUp(self):
        for target, value in (
            ("mail_feeder.utils.user_creation.creation.create_ldap_user", None),
            ("mail_feeder.utils.user_creation.creation.KpiService", None),
        ):
            patcher = patch(target)
            setattr(self, target.rsplit(".", 1)[1], patcher.start())
            self.addCleanup(patcher.stop)
        patcher = patch("mail_feeder.utils.user_creation.creation._suspicious_email", return_value="suspicious@corp.example")
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch("settings.config.get_section", return_value={"domain_aliases": ALIASES})
        patcher.start()
        self.addCleanup(patcher.stop)

    def service(self, own=("au.corp.example", "corp.com.au")):
        with patch("mail_feeder.utils.user_creation.creation._own_domains", return_value=list(own)):
            return UserCreationService()

    def sso(self, username="E12345", email="tom.mehan@au.corp.example"):
        return User.objects.create_user(username, email, "x")

    def test_mail_from_the_alias_domain_maps_to_the_existing_sso_user(self):
        sso = self.sso()
        user = self.service().get_or_create_user("Tom.Mehan@corp.com.au")
        self.assertEqual(user, sso)
        self.assertEqual(User.objects.count(), 1)
        self.KpiService.create_monthly_user_stats.assert_not_called()

    def test_mail_from_the_same_domain_as_an_sso_account_with_an_employee_id_does_not_make_a_second_account(self):
        sso = self.sso("E777", "ann.lee@au.corp.example")
        user = self.service().get_or_create_user("Ann.Lee@au.corp.example")
        self.assertEqual((user, User.objects.count()), (sso, 1))

    def test_a_new_reporter_on_the_alias_domain_gets_one_account_under_the_canonical_address(self):
        user = self.service().get_or_create_user("Tom.Mehan@CORP.com.au")
        self.assertEqual((user.username, user.email), ("tom.mehan@au.corp.example", "tom.mehan@au.corp.example"))
        again = self.service().get_or_create_user("tom.mehan@au.corp.example")
        self.assertEqual((again, User.objects.count()), (user, 1))

    def test_only_the_alias_domain_being_a_company_domain_is_enough(self):
        user = self.service(own=("corp.com.au",)).get_or_create_user("tom.mehan@corp.com.au")
        self.assertEqual(user.username, "tom.mehan@au.corp.example")

    def test_only_the_canonical_domain_being_a_company_domain_is_enough(self):
        user = self.service(own=("au.corp.example",)).get_or_create_user("tom.mehan@corp.com.au")
        self.assertEqual(user.username, "tom.mehan@au.corp.example")

    def test_a_stranger_still_goes_to_the_shared_user(self):
        user = self.service().get_or_create_user("stranger@elsewhere.example")
        self.assertEqual(user.username, "suspicious@corp.example")

    def test_an_old_account_made_under_the_alias_address_is_reused_until_it_is_merged(self):
        old = User.objects.create_user("tom.mehan@corp.com.au", "tom.mehan@corp.com.au", "x")
        user = self.service().get_or_create_user("Tom.Mehan@corp.com.au")
        self.assertEqual((user, User.objects.count()), (old, 1))

    def test_with_both_accounts_present_the_sso_one_gets_the_case(self):
        User.objects.create_user("tom.mehan@corp.com.au", "tom.mehan@corp.com.au", "x")
        sso = self.sso()
        self.assertEqual(self.service().get_or_create_user("tom.mehan@corp.com.au"), sso)


class MinioLookupTest(TestCase):
    def setUp(self):
        patcher = patch("settings.config.get_section", return_value={"domain_aliases": ALIASES})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.sso = User.objects.create_user("E12345", "tom.mehan@au.corp.example", "x")

    def test_the_manifest_address_on_the_alias_domain_resolves_to_the_sso_user(self):
        self.assertEqual(minio._get_user_by_email("Tom.Mehan@corp.com.au"), self.sso)
        self.assertEqual(minio._get_user_by_email("tom.mehan@au.corp.example"), self.sso)
        self.assertIsNone(minio._get_user_by_email("tim.mehan@corp.com.au"))

    def test_the_path_fallback_tries_every_legit_domain_through_the_aliases(self):
        for value in ("corp.com.au", "elsewhere.example"):
            WatcherLegitDomain.objects.create(domain=Domain.objects.create(value=value))
        self.assertEqual(minio._get_user_by_username_variants("tom-mehan"), self.sso)
        self.assertIsNone(minio._get_user_by_username_variants("tim-mehan"))
