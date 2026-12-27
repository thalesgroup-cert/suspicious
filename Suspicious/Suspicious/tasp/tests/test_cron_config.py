import json
import tempfile
from unittest import mock

from django.test import SimpleTestCase

from tasp.cron.utils import load_config


class CronConfigTest(SimpleTestCase):
    def test_storage_without_keys_loads(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
            json.dump({}, file)
            file.flush()
            with mock.patch("settings.config.get_section",
                            side_effect=lambda name: {"endpoint": "s3.amazonaws.com", "credentials": "platform"}
                            if name == "storage.s3" else {}):
                config = load_config(file.name)
        self.assertIsNone(config.s3.access_key)
