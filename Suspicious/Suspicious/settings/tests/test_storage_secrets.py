from unittest import mock

from django.test import SimpleTestCase

from settings import config


class StorageSecretPathTest(SimpleTestCase):
    def section(self, name, plain, secrets, file=None):
        with mock.patch.object(config, "plain_section", return_value=dict(plain)), \
                mock.patch.object(config, "get_secret", side_effect=lambda key, *a, **k: secrets.get(key)), \
                mock.patch.object(config, "settings_get", side_effect=lambda key, default=None: (file or {}).get(key, default)):
            return config.get_section(name)

    def test_the_page_secret_wins_over_the_old_path(self):
        secrets = {"integrations.storage.s3_secret_key": "new", "storage.s3.secret_key": "old",
                   "integrations.storage.gcs_service_account_json": "newkey"}
        self.assertEqual(self.section("storage.s3", {"endpoint": "a:1"}, secrets)["secret_key"], "new")
        self.assertEqual(self.section("storage.gcs", {}, secrets)["service_account_json"], "newkey")

    def test_old_paths_and_the_file_are_read_while_the_new_ones_are_empty(self):
        self.assertEqual(self.section("storage.s3", {}, {"storage.s3.secret_key": "old"})["secret_key"], "old")
        self.assertEqual(self.section("storage.gcs", {}, {}, {"storage.gcs.service_account_json": "f"})
                         ["service_account_json"], "f")

    def test_a_secret_typed_for_one_endpoint_is_not_sent_to_another(self):
        plain = {"endpoint": "new:1", "secret_server": "typed:1"}
        secrets = {"integrations.storage.s3_secret_key": "new"}
        section = self.section("storage.s3", plain, secrets)
        self.assertEqual(section["secret_key"], "")
        self.assertNotIn("secret_server", section)
        ok = self.section("storage.s3", {"endpoint": "typed:1", "secret_server": "typed:1"}, secrets,
                          {"storage.s3.endpoint": "typed:1"})
        self.assertEqual(ok["secret_key"], "new")
