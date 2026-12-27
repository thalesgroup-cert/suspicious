import json
import tempfile
from unittest import mock

from django.test import SimpleTestCase

from tasp.cron import fetch_emails
from tasp.cron.utils import load_config


class CronConfigTest(SimpleTestCase):
    def test_it_loads_without_any_storage_s3_section(self):  # as on GCS
        with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
            json.dump({}, file)
            file.flush()
            with mock.patch("settings.config.get_section", return_value={}):
                self.assertEqual(load_config(file.name).temp_dir, "/tmp/emailAnalysis/")


class FetchEmailsTest(SimpleTestCase):
    def test_a_refused_bucket_listing_does_not_stop_the_feeder_submissions(self):
        with mock.patch.object(fetch_emails, "load_config"), mock.patch.object(fetch_emails, "ensure_dir"), \
                mock.patch.object(fetch_emails, "feeder_bucket", return_value="feeder"), \
                mock.patch.object(fetch_emails, "_process_minio_buckets", side_effect=RuntimeError("denied")), \
                mock.patch.object(fetch_emails, "_process_prefix_submissions") as prefixes, \
                self.assertLogs(fetch_emails.logger, "ERROR"):
            fetch_emails.fetch_and_process_emails("settings.json")
        prefixes.assert_called_once()
