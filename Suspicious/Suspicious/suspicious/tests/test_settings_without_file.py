import json
import os
import tempfile
from unittest import mock

from django.test import SimpleTestCase

from suspicious._config_common import load_settings, settings_get
from suspicious.config_schema import validate_config

ENV = {"DJANGO_SECRET_KEY": "k" * 64, "MYSQL_USER": "u", "MYSQL_PASSWORD": "pw", "MYSQL_DATABASE": "d",
       "MINIO_ROOT_USER": "mu", "MINIO_ROOT_PASSWORD": "mp", "DOMAIN_CORP": "phish.example.com"}


class SettingsWithoutFileTests(SimpleTestCase):
    def read(self, content=None, env=ENV):
        self.addCleanup(load_settings.cache_clear)
        load_settings.cache_clear()
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "settings.json")
        if content is not None:
            with open(path, "w") as fh:
                fh.write(content)
        with mock.patch.dict(os.environ, {**env, "SUSPICIOUS_CONFIG_PATH": path}, clear=True):
            return load_settings()

    def test_no_file_and_empty_file_give_a_bootable_config(self):
        for content in (None, "", "{}"):
            with self.subTest(content=content):
                got = validate_config(self.read(content), source="test")
                self.assertEqual(got["app"]["secret_key"], "k" * 64)
                self.assertEqual((got["database"]["user"], got["database"]["password"], got["database"]["name"]),
                                 ("u", "pw", "d"))
                self.assertEqual(got["database"]["host"], "db_suspicious")
                self.assertEqual((got["storage"]["s3"]["access_key"], got["storage"]["s3"]["secret_key"]),
                                 ("mu", "mp"))
                self.assertIn("phish.example.com", got["app"]["allowed_hosts"])
                self.assertIn("https://phish.example.com", got["app"]["csrf_trusted_origins"])

    def test_a_partial_file_overrides_the_defaults_value_by_value(self):
        got = self.read(json.dumps({"app": {"timezone": "UTC"}, "authentication": {"ldap": {"server_uri": "ldaps://x"}}}))
        self.assertEqual((got["app"]["timezone"], got["app"]["secret_key"]), ("UTC", "k" * 64))
        self.assertEqual(got["authentication"]["ldap"]["server_uri"], "ldaps://x")

    def test_a_file_that_adds_only_a_database_option_keeps_the_defaults(self):
        got = self.read(json.dumps({"database": {"replica": {"host": "db2"}}}))
        self.assertEqual((got["database"]["password"], got["database"]["replica"]["host"]), ("pw", "db2"))
        self.assertEqual(got["app"]["secret_key"], "k" * 64)

    def test_a_full_file_is_read_exactly_as_before(self):
        full = {"app": {"secret_key": "s" * 64}, "database": {"name": "n", "user": "u2", "password": "p2"}}
        self.assertEqual(self.read(json.dumps(full)), full)

    def test_an_unset_variable_adds_nothing(self):
        got = self.read(None, env={"MYSQL_PASSWORD": ""})
        self.assertNotIn("password", got["database"])

    def test_the_defaults_carry_no_password_or_placeholder(self):
        text = json.dumps(self.read(None, env={}))
        for word in ("secret_key\":", "password\":", "api_key", "BASE64", "CHANGE"):
            self.assertNotIn(word, text)


class SecretsWhileDjangoLoadsTests(SimpleTestCase):
    def test_a_secret_read_before_the_database_is_usable_is_not_an_error_nor_remembered(self):
        from django.apps import apps
        from cryptography.fernet import Fernet

        from suspicious import secrets

        key = "integrations.cortex.webhook_secret"
        secrets._CACHE.pop(key, None)
        with mock.patch.dict(os.environ, {"SECRETS_MASTER_KEY": Fernet.generate_key().decode(), "VAULT_ADDR": ""}), \
                mock.patch.object(apps, "models_ready", False), \
                mock.patch.object(secrets, "settings_get", lambda name, default=None: default), \
                mock.patch.object(secrets, "_read_from_db") as read:
            self.assertEqual(secrets.get_secret(key, "fallback"), "fallback")
        read.assert_not_called()
        self.assertNotIn(key, secrets._CACHE)
