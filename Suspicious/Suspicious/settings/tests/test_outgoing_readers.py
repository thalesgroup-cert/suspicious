"""What the Settings page saves for outgoing mail reaches the code that sends it."""
import io
import json
from unittest import mock

from django.core.management import call_command
from django.test import SimpleTestCase, TestCase

from api.tests.test_mailboxes import SecretStoreMixin
from settings.config import get_section
from settings.models import RuntimeConfig
from suspicious import _config_common
from suspicious.secrets import _write_to_db


def row(key, value):
    RuntimeConfig.objects.create(scope="shared", key=key, value=value)


class OutgoingReaderTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        patcher = mock.patch("suspicious._config_common.load_settings",
                             return_value=_config_common.load_shipped_defaults())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_whole_email_section_includes_what_was_saved_per_subsection(self):
        row("email.content", {"team_name": "Blue Team"})
        row("email.links", {"glossary": "https://glossary.example"})
        row("email.templates", {"final": "Done {case_id}"})
        row("email.socials", {"linkedin": "https://social.example/a", "youtube": ""})
        email = get_section("email")
        self.assertEqual((email["content"]["team_name"], email["content"]["footer"]),
                         ("Blue Team", "Limited Distribution"))
        self.assertEqual(email["links"]["glossary"], "https://glossary.example")
        self.assertEqual(email["templates"]["final"], "Done {case_id}")
        self.assertIn("review", email["templates"])
        self.assertEqual(email["socials"], {"linkedin": "https://social.example/a"})  # an emptied one is gone
        self.assertEqual(get_section("email.socials"), {"linkedin": "https://social.example/a"})

    def test_the_smtp_password_is_read_from_its_new_place_then_the_old_one_uncached(self):
        _write_to_db("email.smtp.password", "old-one")
        self.assertEqual(get_section("email.smtp")["password"], "old-one")
        _write_to_db("integrations.smtp.password", "new-one")  # saved by another process
        self.assertEqual(get_section("email.smtp")["password"], "new-one")


class DefaultLinkTests(SimpleTestCase):
    def test_the_submissions_link_defaults_to_this_install(self):
        with mock.patch.dict("os.environ", {"DOMAIN_CORP": "corp.example"}):
            links = _config_common.load_defaults()["email"]["links"]
        self.assertEqual(links["submissions"], "https://corp.example/submissions")


class ImportOverDefaultLinkTests(SecretStoreMixin, TestCase):
    def test_a_link_in_config_json_wins_over_the_built_default(self):
        with mock.patch("suspicious._config_common.load_settings", return_value=_config_common.load_defaults()), \
                mock.patch("sys.stdin", io.StringIO(json.dumps({"mail": {
                    "suspicious_web": "https://portal.example/submissions", "password": "pw-made-up",
                    "server": "smtp.example"}}))):
            call_command("import_feeder_config", stdout=io.StringIO(), stderr=io.StringIO())
            self.assertEqual(get_section("email.links")["submissions"], "https://portal.example/submissions")
            self.assertEqual(get_section("email.smtp")["password"], "pw-made-up")
