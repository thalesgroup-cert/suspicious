"""Logos kept as base64 in the settings are moved to the object store once."""
import base64
import io
from unittest import mock

from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from PIL import Image

from common import branding
from common.storage.base import StoreError
from common.storage.fake import FakeObjectStore
from settings.models import RuntimeConfig, SettingChange

SVG = b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>'


def b64(colour="red", size=(10, 10)):
    out = io.BytesIO()
    Image.new("RGB", size, colour).save(out, "PNG")
    return base64.b64encode(out.getvalue()).decode()


class ImportLogosTests(TestCase):
    def setUp(self):
        cache.clear()
        self.store = FakeObjectStore()
        patcher = mock.patch("common.branding.get_store", return_value=self.store)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.file = {}
        file = mock.patch("settings.management.commands.import_logos.settings_get",
                          lambda key, default=None: self.file.get(key, default))
        file.start()
        self.addCleanup(file.stop)

    def _run(self):
        out = io.StringIO()
        call_command("import_logos", stdout=out, stderr=out)
        cache.clear()
        return out.getvalue()

    def _size(self, slot):
        data = branding.read_image(slot)
        return data and Image.open(io.BytesIO(data)).size

    def test_both_sets_of_names(self):
        self.file["email.logos"] = {"company": b64(size=(1, 1)), "company-png": "data:image/png;base64," + b64(size=(2, 2)),
                                    "acknowledge-badmail": b64(size=(3, 3)), "final": b64(size=(4, 4))}
        self._run()
        self.assertEqual((self._size("company"), self._size("suspicious")), ((2, 2), (3, 3)))

    def test_only_shown_logos_are_taken(self):
        self.file["email.logos"] = {"final": b64(), "modif": b64(), "challenge": b64(), "suspicious": b64()}
        self._run()
        self.assertEqual((self._size("company"), self._size("suspicious")), (None, None))

    def test_the_database_row_wins_over_the_file_and_svg_becomes_png(self):
        self.file["email.logos"] = {"company": b64(size=(1, 1))}
        RuntimeConfig.objects.create(scope="shared", key="email.logos", value={
            "company-svg": "data:image/svg+xml;base64," + base64.b64encode(SVG).decode()})
        self._run()
        self.assertEqual(self._size("company"), (400, 400))  # a vector is drawn to fill the box

    def test_an_existing_image_is_kept(self):
        branding.save_image("company", base64.b64decode(b64(size=(7, 7))))
        self.file["email.logos"] = {"company": b64(size=(1, 1))}
        self._run()
        self._run()
        self.assertEqual(self._size("company"), (7, 7))

    def test_an_address_and_a_bad_value_are_named_not_fetched(self):
        self.file["email.logos"] = {"company": "https://intranet.example/logo.png", "acknowledge-badmail": "@@@"}
        output = self._run()
        self.assertIn("company", output)
        self.assertIn("acknowledge-badmail", output)
        self.assertNotIn("intranet", output)
        self.assertEqual((self._size("company"), self._size("suspicious")), (None, None))

    def test_a_failing_store_warns_and_does_not_fail_the_deploy(self):
        self.file["email.logos"] = {"company": b64()}
        with mock.patch("common.branding.get_store", side_effect=StoreError("unavailable", "down")):
            self.assertIn("storage", self._run())

    def test_a_reset_image_is_not_brought_back_by_the_next_deploy(self):
        self.file["email.logos"] = {"company": b64()}
        self._run()
        branding.delete_image("company")  # what Reset does
        cache.clear()
        self._run()
        self.assertIsNone(self._size("company"))

    def test_a_reset_of_an_uploaded_image_stays_reset(self):
        SettingChange.objects.create(key="branding.company", reset=True)
        self.file["email.logos"] = {"company": b64()}
        self._run()
        self.assertIsNone(self._size("company"))
