import os
import subprocess
import sys
from unittest.mock import patch

from django.apps import apps
from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase

from common.storage import (
    StorageConfigError, StoreError, configured_provider_name, get_presign_store, get_store, reset_store_cache,
)
from common.storage.checks import check_storage_provider

S3 = {"endpoint": "rustfs:9000", "public_endpoint": "localhost:35002", "access_key": "ak",
      "secret_key": "sk", "secure": False}


class RegistryTests(SimpleTestCase):
    def setUp(self):
        reset_store_cache()
        self.addCleanup(reset_store_cache)
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("STORAGE_PROVIDER", None)
        self.cfg = patch("settings.config.get_config", return_value=None)
        self.cfg.start()
        self.addCleanup(self.cfg.stop)
        sec = patch("settings.config.get_section", return_value=dict(S3))
        sec.start()
        self.addCleanup(sec.stop)

    def test_a_missing_setting_is_named(self):
        with patch("settings.config.get_section", return_value={"endpoint": "rustfs:9000", "secret_key": "sk"}):
            with self.assertRaisesRegex(StorageConfigError, r"storage\.s3\.access_key"):
                get_store()

    def test_default_is_s3(self):
        self.assertEqual(configured_provider_name(), "s3")

    def test_env_overrides_default(self):
        os.environ["STORAGE_PROVIDER"] = "nope"
        self.assertEqual(configured_provider_name(), "nope")

    def test_runtime_setting_overrides_env(self):
        os.environ["STORAGE_PROVIDER"] = "nope"
        with patch("settings.config.get_config", return_value="s3"):
            self.assertEqual(configured_provider_name(), "s3")

    def test_unknown_provider_raises_with_known_names(self):
        os.environ["STORAGE_PROVIDER"] = "nope"
        with self.assertRaisesRegex(StorageConfigError, "nope.*s3"):
            get_store()

    def test_store_is_cached_until_reset(self):
        first = get_store()
        self.assertIs(get_store(), first)
        reset_store_cache()
        self.assertIsNot(get_store(), first)

    def test_db_unavailable_falls_back_to_env(self):
        os.environ["STORAGE_PROVIDER"] = "s3"
        with patch("settings.config.get_config", side_effect=RuntimeError("db down")):
            self.assertEqual(configured_provider_name(), "s3")
            os.environ["STORAGE_PROVIDER"] = "nope"
            self.assertEqual(configured_provider_name(), "nope")

    def test_presign_store_uses_public_endpoint(self):
        self.assertIn("localhost:35002", get_presign_store()._client.meta.endpoint_url)
        self.assertIn("rustfs:9000", get_store()._client.meta.endpoint_url)

    def _check(self, env, json_value):
        if env is None:
            os.environ.pop("STORAGE_PROVIDER", None)
        else:
            os.environ["STORAGE_PROVIDER"] = env
        with patch("common.storage.checks.settings_get", return_value=json_value):
            return check_storage_provider(None)

    def test_startup_check_both_unset_passes(self):
        self.assertEqual(self._check(None, None), [])

    def test_startup_check_both_valid_passes(self):
        self.assertEqual(self._check("s3", "s3"), [])

    def test_startup_check_reports_unknown_env_even_if_json_valid(self):
        errors = self._check("nope", "s3")
        self.assertEqual([e.id for e in errors], ["storage.E001"])
        self.assertIn("env", errors[0].msg)

    def test_startup_check_reports_unknown_json_even_if_env_valid(self):
        errors = self._check("s3", "bogus")
        self.assertEqual([e.id for e in errors], ["storage.E001"])
        self.assertIn("settings.json", errors[0].msg)


class ReadyValidationTests(SimpleTestCase):
    def _ready(self, env, json_value):
        if env is None:
            os.environ.pop("STORAGE_PROVIDER", None)
        else:
            os.environ["STORAGE_PROVIDER"] = env
        with patch("common.storage.checks.settings_get", return_value=json_value), \
                patch("suspicious.otel.configure"):
            apps.get_app_config("suspicious").ready()

    def setUp(self):
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)

    def test_unset_and_valid_values_do_not_raise(self):
        self._ready(None, None)
        self._ready("s3", "s3")

    def test_bad_env_value_raises_naming_value_source_and_providers(self):
        with self.assertRaisesRegex(ImproperlyConfigured, r"'nope'.*env STORAGE_PROVIDER.*s3"):
            self._ready("nope", None)

    def test_bad_settings_json_value_raises(self):
        with self.assertRaisesRegex(ImproperlyConfigured, r"'bogus'.*settings.json storage.provider.*s3"):
            self._ready(None, "bogus")


class GcsRegistryTests(SimpleTestCase):
    def setUp(self):
        reset_store_cache()
        self.addCleanup(reset_store_cache)
        env = patch.dict(os.environ, {"STORAGE_PROVIDER": "gcs"})
        env.start()
        self.addCleanup(env.stop)

    def test_gcs_is_registered_and_lazy(self):
        code = ("import sys, common.storage.registry as r\n"
                "assert 'gcs' in r.known_providers()\n"
                "assert 'google.cloud.storage' not in sys.modules\n"
                "assert 'common.storage.gcs' not in sys.modules\n")
        subprocess.run([sys.executable, "-c", code], check=True,
                       cwd=os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

    def test_unknown_provider_message_lists_gcs(self):
        os.environ["STORAGE_PROVIDER"] = "nope"
        with patch("settings.config.get_config", return_value=None), \
                self.assertRaisesRegex(StorageConfigError, "nope.*gcs.*s3"):
            get_store()

    def test_get_store_builds_gcs_from_config(self):
        cfg = {"credentials": "anonymous", "api_endpoint": "http://localhost:4443", "project": "p"}
        with patch("settings.config.get_config", return_value=None), \
                patch("settings.config.get_section", return_value=cfg) as section:
            store = get_store()
        section.assert_called_once_with("storage.gcs")
        self.assertEqual(type(store).__name__, "GcsStore")


class GcsDefaultBucketWarningTests(SimpleTestCase):
    def _check(self, provider, s3=None):
        from common.storage.checks import check_gcs_default_buckets

        def get(key, default=None):
            return {"storage.provider": provider}.get(key, (s3 or {}).get(key.rsplit(".", 1)[-1], default)
                                                      if key.startswith("storage.s3.") else default)

        with patch.dict(os.environ, {"STORAGE_PROVIDER": ""}), patch("common.storage.checks.settings_get", get):
            return check_gcs_default_buckets(None)

    def test_gcs_with_default_names_warns(self):
        warnings = self._check("gcs")
        self.assertEqual([w.id for w in warnings], ["storage.W001"])
        for name in ("suspicious-media", "suspicious-avatars", "mail-previews", "analyzer-screenshots"):
            self.assertIn(name, warnings[0].msg)

    def test_aws_with_a_platform_role_and_default_names_warns_too(self):
        # S3 bucket names are global as well: the role would write to whoever owns the name
        self.assertEqual([w.id for w in self._check("s3", {"credentials": "platform"})], ["storage.W001"])
        self.assertEqual(self._check("s3"), [])

    def test_explicit_names_are_not_listed(self):
        msg = self._check("gcs", {"media_bucket": "acme-media", "avatars_bucket": "acme-av"})[0].msg
        self.assertNotIn("suspicious-media", msg)
        self.assertNotIn("suspicious-avatars", msg)

    def test_overridden_preview_and_screenshot_buckets_are_not_listed(self):
        from django.test import override_settings

        with override_settings(MAIL_PREVIEW_BUCKET="acme-prev", SCREENSHOT_BUCKET="acme-shots"):
            msg = self._check("gcs")[0].msg
        self.assertNotIn("mail-previews", msg)
        self.assertNotIn("analyzer-screenshots", msg)

    def test_the_new_storage_keys_clear_the_warning_and_the_ai_buckets_are_listed_by_default(self):
        msg = self._check("gcs")[0].msg
        for name in ("ai-models", "ai-datasets"):
            self.assertIn(name, msg)
        msg = self._check("gcs", {"previews_bucket": "p", "screenshots_bucket": "s",
                                  "ai_models_bucket": "m", "ai_datasets_bucket": "d"})[0].msg
        for name in ("mail-previews", "analyzer-screenshots", "ai-models", "ai-datasets"):
            self.assertNotIn(name, msg)

    def test_an_environment_variable_clears_the_warning_too(self):
        with patch.dict(os.environ, {"MAIL_PREVIEW_BUCKET": "acme-prev"}):
            msg = self._check("gcs")[0].msg
        self.assertNotIn("mail-previews", msg)

    def test_s3_does_not_warn(self):
        self.assertEqual(self._check("s3"), [])


class SavedStampTests(SimpleTestCase):
    """A save on the Settings page writes ``storage.saved``: every process then rebuilds its client."""

    def setUp(self):
        reset_store_cache()
        self.addCleanup(reset_store_cache)
        self.stamp = None
        self.database_down = False

        def stored():
            if self.database_down:
                raise OSError("database down")
            return self.stamp

        for target, side_effect in (("common.storage.registry._stored_stamp", stored),
                                    ("settings.config.get_config",
                                     lambda key, default=None: self.stamp if key == "storage.saved" else default),
                                    ("settings.config.get_section", lambda name: dict(S3))):
            patcher = patch(target, side_effect=side_effect)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_new_stamp_rebuilds_the_clients_once(self):
        first, links = get_store(), get_presign_store()
        self.stamp = "one"
        second = get_store()
        self.assertIsNot(second, first)
        self.assertIsNot(get_presign_store(), links)
        self.assertIs(get_store(), second)

    def test_a_stamp_that_cannot_be_read_keeps_the_client(self):
        self.stamp = "one"
        first = get_store()
        self.stamp = None
        self.assertIs(get_store(), first)
        with patch("settings.config.get_config", side_effect=OSError("down")):
            self.assertIs(get_store(), first)

    def test_with_the_database_down_a_saved_setup_is_never_built_from_the_file(self):
        first = get_store()
        self.stamp, self.database_down = "one", True
        self.assertIs(get_store(), first)  # the one already built stays
        reset_store_cache()
        with self.assertRaises(StoreError) as caught:
            get_store()  # nothing built yet: fail rather than use settings.json
        self.assertEqual(caught.exception.code, "unavailable")
        self.database_down = False
        self.assertIsNotNone(get_store())

    def test_the_sections_are_read_again_before_a_rebuild(self):
        self.stamp = "one"
        with patch("settings.config.invalidate_cache") as invalidate:
            get_store()
        self.assertEqual({call.args[0] for call in invalidate.call_args_list},
                         {"storage.provider", "storage.s3", "storage.gcs"})

    def test_a_build_that_fails_keeps_the_old_client_and_is_tried_again(self):
        first = get_store()
        self.stamp = "one"
        with patch("settings.config.get_section", side_effect=RuntimeError("vault")):
            self.assertIs(get_store(), first)
        self.assertIsNot(get_store(), first)

    def test_build_makes_a_client_of_given_values_and_keeps_none(self):
        from common.storage.registry import build

        store = build("s3", {**S3, "endpoint": "other:9000"}, False)
        self.assertEqual(store._client.meta.endpoint_url, "http://other:9000")
        self.assertIsNot(get_store(), store)
        with self.assertRaisesMessage(StorageConfigError, "storage.s3.access_key is not set"):
            build("s3", {"endpoint": "x:1"}, False)


class MediaBucketTests(SimpleTestCase):
    def test_the_media_storage_follows_a_saved_bucket_and_client(self):
        from common.storage.fake import FakeObjectStore
        from suspicious.storage_backends import MinioMediaStorage

        first, second = FakeObjectStore(), FakeObjectStore()
        storage = MinioMediaStorage()
        with patch("suspicious.storage_backends.get_store", return_value=first), \
                patch("common.branding.media_bucket", return_value="one"):
            self.assertIs(storage.client, first)
        with patch("suspicious.storage_backends.get_store", return_value=second), \
                patch("common.branding.media_bucket", return_value="two"):
            self.assertIs(storage.client, second)
        self.assertEqual((first.list_buckets(), second.list_buckets()), (["one"], ["two"]))
