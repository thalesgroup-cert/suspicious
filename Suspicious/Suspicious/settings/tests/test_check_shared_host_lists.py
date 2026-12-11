import io

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import SimpleTestCase, TestCase

from domain_process.models import Domain
from settings.management.commands.check_shared_host_lists import is_shared_host
from settings.models import AllowListDomain, DenyListDomain


class IsSharedHostTest(SimpleTestCase):
    def test_platforms_are_shared_and_names_under_them_are_not(self):
        for value in ("github.io", "pages.dev", "workers.dev", "blogspot.com", "GitHub.io."):
            self.assertTrue(is_shared_host(value), value)
        for value in ("alice.github.io", "example.com", "corp.co.uk", "co.uk", "evil.test", "", None):
            self.assertFalse(is_shared_host(value), value)


class CommandTest(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("u", "u@meridian.example", "x")

    def run_command(self):
        out = io.StringIO()
        try:
            call_command("check_shared_host_lists", stdout=out)
            code = 0
        except SystemExit as exc:
            code = exc.code
        return code, out.getvalue()

    def test_clean_lists_exit_zero(self):
        AllowListDomain.objects.create(domain=Domain.objects.create(value="meridian.example"), user=self.user)
        code, text = self.run_command()
        self.assertEqual(code, 0)
        self.assertIn("No entry", text)

    def test_a_platform_entry_is_listed_and_exits_one(self):
        AllowListDomain.objects.create(domain=Domain.objects.create(value="github.io"), user=self.user)
        DenyListDomain.objects.create(domain=Domain.objects.create(value="pages.dev"), user=self.user)
        AllowListDomain.objects.create(domain=Domain.objects.create(value="alice.github.io"), user=self.user)
        code, text = self.run_command()
        self.assertEqual(code, 1)
        self.assertIn("AllowListDomain: github.io", text)
        self.assertIn("DenyListDomain: pages.dev", text)
        self.assertNotIn("alice.github.io", text)
