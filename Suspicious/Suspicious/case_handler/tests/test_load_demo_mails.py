import email
from email import policy
import io
import re
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

from api.serializers.submit import EXTERNAL_REF_PATTERN
from case_handler.management.commands.load_demo_mails import DEMO_DIR, REF_PREFIX, demo_files


class DemoMailsTest(TestCase):
    def test_every_demo_mail_parses_and_uses_only_reserved_domains(self):
        files = demo_files()
        self.assertGreaterEqual(len(files), 6)
        for path in files:
            with self.subTest(mail=path.name):
                msg = email.message_from_bytes(path.read_bytes())
                self.assertTrue(msg["Subject"] and msg["From"] and msg["Message-ID"])
                text = path.read_text()
                for host in re.findall(r"@([\w.-]+)|https?://([\w.-]+)", text):
                    domain = next(h for h in host if h)
                    self.assertRegex(domain, r"\.(example|test|invalid)$", f"{domain} is a real-looking domain")
                self.assertRegex(REF_PREFIX + path.stem, EXTERNAL_REF_PATTERN)

    def test_the_invoice_mail_trips_the_attachment_checks(self):
        from connectors.contrib.attachment_checks import checks

        msg = email.message_from_bytes((DEMO_DIR / "02-invoice-double-extension.eml").read_bytes(), policy=policy.default)
        kinds = {f.kind for f in checks.analyse_message(msg)["findings"]}
        self.assertIn("double_extension", kinds)

    def test_no_superuser_is_an_error(self):
        with self.assertRaisesMessage(CommandError, "createsuperuser"):
            call_command("load_demo_mails", stdout=io.StringIO())

    def test_list_names_the_files(self):
        out = io.StringIO()
        call_command("load_demo_mails", "--list", stdout=out)
        self.assertIn("01-password-expiry-phish.eml", out.getvalue())

    def test_each_mail_is_posted_once_with_its_own_reference(self):
        get_user_model().objects.create_superuser("demo-admin", "a@meridian.example", "x")
        posted = []

        class Resp:
            status_code = 201

        def fake_post(self, url, data, format=None, **kw):
            posted.append((url, data["external_ref"], data["file"].name))
            return Resp()

        with patch("rest_framework.test.APIClient.post", fake_post):
            call_command("load_demo_mails", stdout=io.StringIO())
        self.assertEqual(len(posted), len(demo_files()))
        self.assertEqual(len({p[1] for p in posted}), len(posted))
        self.assertTrue(all(p[0] == "/api/submit/file/" for p in posted))
