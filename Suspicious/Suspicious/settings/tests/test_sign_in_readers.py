"""The sign-in secrets: new place first, old place still read, and only for the server they were typed for."""
from unittest import mock

from django.test import TestCase

from api.tests.test_mailboxes import SecretStoreMixin
from settings.config import SCOPE_SECTIONS, get_section
from settings.models import RuntimeConfig
from suspicious import _config_common
from suspicious.secrets import _write_to_db

CASES = (("authentication.ldap", "server_uri", "password_server", "bind_password", "integrations.ldap.bind_password"),
         ("authentication.oidc", "server_url", "secret_server", "client_secret", "integrations.oidc.client_secret"))


class SignInSecretTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.file = _config_common.load_shipped_defaults()
        patcher = mock.patch("suspicious._config_common.load_settings", lambda: self.file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_secret_follows_its_server_and_no_other(self):
        for section, server, bound, field, new_path in CASES:
            with self.subTest(section=section):
                _write_to_db(f"{section}.{field}", "from-ops")
                _write_to_db(new_path, "typed")
                row = RuntimeConfig.objects.create(scope="backend", key=section,
                                                   value={server: "a.example", bound: "a.example"})
                got = get_section(section)
                self.assertEqual(got[field], "typed")
                self.assertNotIn(bound, got)
                row.value = {server: "b.example", bound: "a.example"}
                row.save()
                from django.core.cache import cache
                cache.clear()
                self.assertEqual(get_section(section)[field], "from-ops")

    def test_a_deploy_reseeds_both_sections(self):
        self.assertLessEqual({"authentication.ldap", "authentication.oidc"}, set(SCOPE_SECTIONS["backend"]))
