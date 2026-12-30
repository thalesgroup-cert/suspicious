"""The mail images: what an upload becomes, and what a failing store does."""
import io
import struct
import zlib
from unittest import mock

from django.core.cache import cache
from django.test import SimpleTestCase
from PIL import Image

from common import branding
from common.storage.base import StoreError
from common.storage.fake import FakeObjectStore


def picture(fmt="PNG", size=(40, 20), frames=1):
    out = io.BytesIO()
    images = [Image.new("RGB", size, (i * 90, 0, 0)) for i in range(frames)]
    images[0].save(out, fmt, **({"save_all": True, "append_images": images[1:]} if frames > 1 else {}))
    return out.getvalue()


def huge_png_header():
    """A valid PNG that declares 20000 x 20000 pixels and holds none."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 20000, 20000, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"")) + chunk(b"IEND", b""))


class NormalizeTests(SimpleTestCase):
    def _open(self, data):
        return Image.open(io.BytesIO(data))

    def test_a_large_picture_is_scaled_into_the_box(self):
        image = self._open(branding.normalize(picture("JPEG", (2000, 100))))
        self.assertEqual((image.format, image.size), ("PNG", (600, 30)))

    def test_other_formats_become_a_single_png_frame(self):
        for data in (picture("WEBP"), picture("GIF", frames=2)):
            image = self._open(branding.normalize(data))
            self.assertEqual((image.format, getattr(image, "n_frames", 1)), ("PNG", 1))

    def test_refused_files(self):
        for data in (b"hello", b'<svg xmlns="http://www.w3.org/2000/svg"/>', picture("BMP"),
                     picture() + b"0" * branding.MAX_UPLOAD_BYTES, huge_png_header(), picture()[:40]):
            with self.subTest(data=data[:12]), self.assertRaises(ValueError):
                branding.normalize(data)


class StoreTests(SimpleTestCase):
    def setUp(self):
        cache.clear()
        self.store = FakeObjectStore()
        patcher = mock.patch("common.branding.get_store", return_value=self.store)
        patcher.start()
        self.addCleanup(patcher.stop)
        section = mock.patch("settings.config.plain_section", return_value={"media_bucket": "media"})
        section.start()
        self.addCleanup(section.stop)

    def test_save_read_delete(self):
        self.assertIsNone(branding.read_image("company"))
        digest = branding.save_image("company", picture())
        stored = branding.read_image("company")
        self.assertEqual(self._open(stored).size, (40, 20))
        self.assertEqual(len(digest), 12)
        branding.delete_image("company")
        branding.delete_image("company")
        self.assertIsNone(branding.read_image("company"))

    def _open(self, data):
        return Image.open(io.BytesIO(data))

    def test_data_uri(self):
        self.assertEqual(branding.data_uri("company"), "")
        branding.save_image("company", picture())
        self.assertTrue(branding.data_uri("company").startswith("data:image/png;base64,"))

    def test_a_failing_store(self):
        with mock.patch.object(self.store, "bucket_exists", side_effect=StoreError("unavailable", "down")), \
             mock.patch.object(self.store, "open", side_effect=StoreError("unavailable", "down")):
            self.assertEqual(branding.data_uri("company"), "")
            with self.assertRaises(branding.StoreUnavailable):
                branding.read_image("company")
        branding.save_image("company", picture())  # the failure was not cached
        self.assertIsNotNone(branding.read_image("company"))

    def test_the_store_is_not_read_again_within_the_cache_time(self):
        branding.save_image("company", picture())
        branding.read_image("company")
        with mock.patch.object(self.store, "open", side_effect=AssertionError("read twice")):
            self.assertIsNotNone(branding.read_image("company"))

    def test_only_the_suspicious_logo_is_shipped(self):
        self.assertIsNone(branding.default_image("company"))
        self.assertEqual(self._open(branding.default_image("suspicious")).format, "PNG")


class MailsWithAFailingStoreTests(SimpleTestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)

    def test_the_mails_ask_a_failing_store_once_and_the_page_still_hears_of_it(self):
        with mock.patch("common.branding.get_store", side_effect=StoreError("unavailable", "down")) as asked:
            self.assertEqual((branding.data_uri("company"), branding.data_uri("company")), ("", ""))
            self.assertEqual(asked.call_count, 1)
            with self.assertRaises(branding.StoreUnavailable):
                branding.read_image("company")
