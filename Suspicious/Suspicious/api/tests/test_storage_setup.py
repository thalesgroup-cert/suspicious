"""Settings > Storage: what a superuser can change, and what a refused save leaves alone."""
import json
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from rest_framework.test import APITestCase

from common.storage import StoreError
from common.storage.fake import FakeObjectStore
from settings import config
from settings.models import RuntimeConfig, SettingChange

URL = "/api/settings/storage/"


class StorageSetupTest(APITestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.root = User.objects.create_superuser("root", "root@corp.test", "x")
        self.client.force_authenticate(self.root)
        RuntimeConfig.objects.update_or_create(scope="shared", key="storage.s3", defaults={"value": {
            "endpoint": "rustfs:9000", "access_key": "ak", "secure": False}})
        self.secrets = {"storage.s3.secret_key": "STORED-SECRET"}
        self.store = FakeObjectStore()
        self.built = []

        def build(name, cfg, presign):
            self.built.append((name, dict(cfg), presign))
            return self.store

        for target, kwargs in (
                ("settings.config.get_secret", {"side_effect": lambda key, *a, **k: self.secrets.get(key)}),
                ("settings.storage_setup.set_secret", {"side_effect": self.secrets.__setitem__}),
                ("settings.storage_setup.build", {"side_effect": build}),
                ("settings.storage_status._send", {"return_value": 200})):
            patcher = mock.patch(target, **kwargs)
            setattr(self, target.rsplit(".", 1)[1], patcher.start())
            self.addCleanup(patcher.stop)

    def put(self, body):
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.put(URL, body, format="json")

    def saved(self, key="storage.s3"):
        row = RuntimeConfig.objects.filter(key=key).first()
        return row.value if row else None

    def test_only_superusers_get_the_form_or_save(self):
        form = self.client.get(URL).data["form"]
        self.assertEqual((form["provider"], form["s3"]["endpoint"], form["s3"]["access_key"]),
                         ("s3", "rustfs:9000", "ak"))
        self.assertEqual((form["has_secret_key"], form["buckets"]["feeder_bucket"]), (True, "suspicious-feeder"))
        self.assertNotIn("STORED-SECRET", json.dumps(form))
        with mock.patch("api.permissions.feeder.CanManageFeeder.has_permission", return_value=True):
            self.client.force_authenticate(User.objects.create_user("admin", "a@corp.test", "x"))
            self.assertNotIn("form", self.client.get(URL).data)
            self.assertEqual(self.put({"provider": "s3"}).status_code, 403)

    def test_a_save_is_tested_stored_logged_and_stamped(self):
        response = self.put({"provider": "s3", "s3": {"region": "eu-west-3", "secret_key": "NEW-SECRET"}})
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(self.built[0][1]["secret_key"], "NEW-SECRET")
        self.assertEqual(self.saved()["region"], "eu-west-3")
        self.assertNotIn("secret_key", self.saved())
        self.assertEqual(self.secrets["integrations.storage.s3_secret_key"], "NEW-SECRET")
        self.assertEqual(config.get_section("storage.s3")["secret_key"], "NEW-SECRET")
        self.assertTrue(self.saved("storage.saved"))
        change = SettingChange.objects.get(key="storage")
        self.assertEqual(change.new_value["secret_changed"], True)
        self.assertNotIn("SECRET", json.dumps([change.old_value, change.new_value]))
        self.assertNotIn("NEW-SECRET", json.dumps(response.data))

    def test_keys_found_in_the_file_are_not_copied_into_the_database(self):
        RuntimeConfig.objects.filter(key="storage.s3").update(value={
            "endpoint": "rustfs:9000", "access_key": "ak", "secure": False, "secret_key": "FILE-SECRET"})
        cache.clear()
        self.assertEqual(self.put({"provider": "s3", "s3": {"region": "eu"}}).status_code, 200)
        self.assertNotIn("secret_key", self.saved())

    def test_a_new_endpoint_needs_the_secret_typed_again(self):
        response = self.put({"provider": "s3", "s3": {"endpoint": "evil:9000"}, "confirm": True})
        self.assertEqual(response.status_code, 400)
        self.assertIn("secret key again", response.data["error"])
        self.assertEqual(self.built, [])

    def test_moving_needs_a_confirmation(self):
        body = {"provider": "s3", "buckets": {"feeder_bucket": "acme-feeder"}}
        response = self.put(body)
        self.assertEqual(response.status_code, 409)
        self.assertIn("stay", response.data["confirm"])
        self.assertNotIn("feeder_bucket", self.saved())
        self.assertEqual(self.put({**body, "confirm": True}).status_code, 200)
        self.assertEqual(self.saved()["feeder_bucket"], "acme-feeder")

    def test_a_failed_test_saves_nothing(self):
        self.store.ensure_bucket("suspicious-feeder")
        self.store.put = mock.Mock(side_effect=StoreError("access_denied", "no"))
        response = self.put({"provider": "s3", "s3": {"region": "eu", "secret_key": "NEW-SECRET"}})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data["buckets"][0]["result"], "failed")
        self.assertIsNone(self.saved("storage.saved"))
        self.assertNotIn("region", self.saved())
        self.assertNotIn("integrations.storage.s3_secret_key", self.secrets)

    def test_a_secret_store_that_is_down_saves_nothing(self):
        self.set_secret.side_effect = RuntimeError("vault")
        response = self.put({"provider": "s3", "s3": {"region": "eu", "secret_key": "NEW-SECRET"}})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("region", self.saved())
        self.assertIsNone(self.saved("storage.saved"))

    def test_values_that_cannot_work_are_refused(self):
        for body, words in (
                ({"provider": "ftp"}, "Provider"),
                ({"provider": "s3", "s3": {"endpoint": "http://x"}}, "Endpoint"),
                ({"provider": "s3", "s3": {"credentials": "platform"}}, "TLS"),
                ({"provider": "s3", "s3": {"api_endpoint": "x"}}, "Unknown field"),
                ({"provider": "s3", "buckets": {"feeder_bucket": "No Spaces"}}, "bucket"),
                ({"provider": "gcs", "gcs": {"credentials": "service_account",
                                             "service_account_json": "{nope"}}, "key file")):
            response = self.put({**body, "confirm": True})
            self.assertEqual(response.status_code, 400, body)
            self.assertIn(words.lower(), response.data["error"].lower(), body)
        self.assertIsNone(self.saved("storage.saved"))

    def test_a_bucket_name_is_read_without_the_secret_store(self):
        from common import branding

        with mock.patch("settings.config.get_secret", side_effect=RuntimeError("vault down")):
            self.assertEqual(branding.media_bucket(), "suspicious-media")
            self.assertEqual(self.client.get(URL).status_code, 503)  # the form asks whether a key is saved

    def test_a_store_where_nothing_exists_is_tried_for_real(self):
        self.store.ensure_bucket = mock.Mock(side_effect=StoreError("not_found", "no such place"))
        response = self.put({"provider": "s3", "s3": {"region": "eu"}})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data["buckets"][0]["result"], "failed")
        self.assertIsNone(self.saved("storage.saved"))

    def test_two_purposes_cannot_be_given_the_same_bucket(self):
        for key in ("previews_bucket", "web_bucket"):
            response = self.put({"provider": "s3", "buckets": {key: "suspicious-feeder"}, "confirm": True})
            self.assertEqual(response.status_code, 400)
            self.assertIn("same bucket", response.data["error"])

    def test_going_back_to_stored_keys_needs_the_secret_typed_again(self):
        self.put({"provider": "s3", "s3": {"credentials": "platform", "endpoint": "new:443", "secure": True},
                  "confirm": True})
        response = self.put({"provider": "s3", "s3": {"credentials": "keys"}})
        self.assertEqual(response.status_code, 400)
        self.assertIn("secret key again", response.data["error"])

    def test_platform_identity_is_not_blocked_by_an_unused_link_switch(self):
        RuntimeConfig.objects.filter(key="storage.s3").update(value={
            "endpoint": "s3.example:443", "secure": True, "public_secure": False, "access_key": "ak"})
        cache.clear()
        response = self.put({"provider": "s3", "s3": {"credentials": "platform"}})
        self.assertEqual(response.status_code, 200, response.data)

    def test_a_secret_the_file_would_win_over_is_refused(self):
        with mock.patch("settings.storage_setup._prefer_settings", return_value=True), \
                mock.patch("settings.storage_setup.settings_get", return_value="file-key"):
            response = self.put({"provider": "s3", "s3": {"secret_key": "NEW-SECRET"}})
        self.assertEqual(response.status_code, 400)
        self.assertIn("SECRETS_PREFER_SETTINGS", response.data["error"])

    def test_a_secret_for_another_sign_in_mode_is_not_kept(self):
        body = {"provider": "s3", "s3": {"credentials": "platform", "secure": True, "secret_key": "UNTRIED"}}
        self.assertEqual(self.put(body).status_code, 200)
        self.assertNotIn("integrations.storage.s3_secret_key", self.secrets)

    def test_the_provider_is_pinned_only_when_it_changes(self):
        self.put({"provider": "s3", "s3": {"region": "eu"}})
        self.assertIsNone(self.saved("storage.provider"))

    def test_a_move_to_gcs_on_a_sovereign_domain(self):
        body = {"provider": "gcs", "gcs": {"universe_domain": "s3nsapis.fr", "project": "p"}, "confirm": True}
        response = self.put(body)
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(self.built[0][0], "gcs")
        self.assertEqual(self.saved("storage.gcs")["universe_domain"], "s3nsapis.fr")
        self.assertEqual(response.data["form"]["bundle_host"], "storage.s3nsapis.fr:443")

    def test_a_name_fixed_by_the_environment_is_locked(self):
        with mock.patch.dict("os.environ", {"SCREENSHOT_BUCKET": "from-env"}):
            form = self.client.get(URL).data["form"]
            self.assertEqual((form["locked"], form["buckets"]["screenshots_bucket"]),
                             (["screenshots_bucket"], "from-env"))
            response = self.put({"provider": "s3", "buckets": {"screenshots_bucket": "other"}, "confirm": True})
        self.assertEqual(response.status_code, 400)
