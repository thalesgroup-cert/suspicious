import os
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from common.storage.buckets import DEFAULTS, bucket_name


def section(**kw):
    return patch("common.storage.buckets.get_section", return_value=kw)


class BucketNameTests(SimpleTestCase):
    def test_defaults_are_the_names_used_before_they_were_configurable(self):
        with section(), patch.dict(os.environ, {}, clear=False):
            for var in ("MAIL_PREVIEW_BUCKET", "SCREENSHOT_BUCKET", "AI_MODELS_BUCKET", "AI_DATASETS_BUCKET"):
                os.environ.pop(var, None)
            self.assertEqual(
                {k: bucket_name(k) for k in DEFAULTS},
                {"previews": "mail-previews", "screenshots": "analyzer-screenshots",
                 "ai_models": "ai-models", "ai_datasets": "ai-datasets"})

    def test_the_storage_s3_key_names_the_bucket(self):
        with section(previews_bucket="acme-prev", screenshots_bucket="acme-shots",
                     ai_models_bucket="acme-models", ai_datasets_bucket="acme-data"):
            self.assertEqual(bucket_name("previews"), "acme-prev")
            self.assertEqual(bucket_name("screenshots"), "acme-shots")
            self.assertEqual(bucket_name("ai_models"), "acme-models")
            self.assertEqual(bucket_name("ai_datasets"), "acme-data")

    def test_the_environment_beats_a_django_setting_beats_the_key(self):
        with section(previews_bucket="from-key"):
            self.assertEqual(bucket_name("previews"), "from-key")
            with override_settings(MAIL_PREVIEW_BUCKET="from-setting"):
                self.assertEqual(bucket_name("previews"), "from-setting")
                with patch.dict(os.environ, {"MAIL_PREVIEW_BUCKET": "from-env"}):
                    self.assertEqual(bucket_name("previews"), "from-env")

    def test_empty_values_fall_through(self):
        with section(previews_bucket=""), patch.dict(os.environ, {"MAIL_PREVIEW_BUCKET": ""}):
            self.assertEqual(bucket_name("previews"), "mail-previews")

    def test_a_config_that_cannot_be_read_gives_the_default(self):
        with patch("common.storage.buckets.get_section", side_effect=RuntimeError("db down")):
            self.assertEqual(bucket_name("ai_models"), "ai-models")

    def test_without_runtime_the_file_is_read_and_the_database_is_not(self):
        with patch("common.storage.buckets.get_section", side_effect=AssertionError("db")), \
                patch("common.storage.buckets.settings_get", return_value="from-file") as get:
            self.assertEqual(bucket_name("screenshots", runtime=False), "from-file")
        get.assert_called_once_with("storage.s3.screenshots_bucket", None)

    def test_an_unknown_kind_is_refused(self):
        with self.assertRaises(KeyError):
            bucket_name("nope")
