"""Uploading and resetting the mail images."""
import io
from unittest import mock

from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from PIL import Image
from rest_framework.test import APIClient

from common.storage.base import StoreError
from common.storage.fake import FakeObjectStore
from settings.models import SettingChange

BASE = "/api/settings/branding/"


def picture(colour="red"):
    out = io.BytesIO()
    Image.new("RGB", (30, 30), colour).save(out, "PNG")
    return SimpleUploadedFile("logo.png", out.getvalue(), content_type="image/png")


def _client(name, group=None):
    user = User.objects.create_user(name, password="x")
    if group:
        user.groups.add(Group.objects.get_or_create(name=group)[0])
    client = APIClient()
    client.force_authenticate(user)
    return client


class BrandingApiTests(TestCase):
    def setUp(self):
        cache.clear()
        self.store = FakeObjectStore()
        patcher = mock.patch("common.branding.get_store", return_value=self.store)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = _client("cfg-admin", "Admin")

    def _images(self):
        res = self.client.get(BASE)
        self.assertEqual(res.status_code, 200)
        return {i["slot"]: i for i in res.data["images"]}

    def _upload(self, slot="company", file=None):
        return self.client.put(f"{BASE}{slot}/", {"file": file or picture()}, format="multipart")

    def test_without_upload_only_the_suspicious_logo_is_shown(self):
        images = self._images()
        self.assertEqual((images["company"]["image"], images["company"]["uploaded"]), ("", False))
        self.assertTrue(images["suspicious"]["image"].startswith("data:image/png;base64,"))
        self.assertFalse(images["suspicious"]["uploaded"])

    def test_upload_then_reset(self):
        shipped = self._images()["suspicious"]["image"]
        res = self._upload("suspicious")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.data["uploaded"])
        self.assertNotEqual(res.data["image"], shipped)
        self.assertEqual(res.data["last_change"]["user"], "cfg-admin")

        res = self.client.delete(f"{BASE}suspicious/")
        self.assertEqual((res.status_code, res.data["uploaded"], res.data["image"]), (200, False, shipped))
        self.assertTrue(res.data["last_change"]["reset"])
        self.assertEqual(SettingChange.objects.filter(key="branding.suspicious").count(), 2)

    def test_a_reset_without_upload_records_nothing(self):
        self.assertEqual(self.client.delete(f"{BASE}company/").status_code, 200)
        self.assertFalse(SettingChange.objects.exists())

    def test_refused_requests_change_nothing(self):
        bad = SimpleUploadedFile("logo.png", b"not a picture", content_type="image/png")
        big = SimpleUploadedFile("logo.png", b"0" * 1_048_577, content_type="image/png")
        for res in (self._upload(file=bad), self._upload(file=big),
                    self.client.put(f"{BASE}company/", {}, format="multipart"),
                    self.client.put(f"{BASE}company/", {"file": "text"}, format="multipart")):
            self.assertEqual(res.status_code, 400)
            self.assertIn("error", res.data)
        self.assertEqual(self._upload("avatar").status_code, 404)
        self.assertEqual(self.client.delete(f"{BASE}avatar/").status_code, 404)
        self.assertFalse(SettingChange.objects.exists())
        self.assertFalse(self._images()["company"]["uploaded"])

    def test_cert_may_and_others_may_not(self):
        self.assertEqual(_client("cfg-cert", "CERT").get(BASE).status_code, 200)
        other = _client("cfg-user")
        self.assertEqual(other.get(BASE).status_code, 403)
        self.assertEqual(other.put(f"{BASE}company/", {"file": picture()}, format="multipart").status_code, 403)
        self.assertEqual(other.delete(f"{BASE}company/").status_code, 403)

    def test_a_failing_store(self):
        down = StoreError("unavailable", "down")
        with mock.patch.object(self.store, "bucket_exists", side_effect=down), \
             mock.patch.object(self.store, "open", side_effect=down), \
             mock.patch.object(self.store, "put", side_effect=down):
            self.assertEqual(self.client.get(BASE).status_code, 503)
            self.assertEqual(self._upload().status_code, 503)
        self.assertFalse(SettingChange.objects.exists())
