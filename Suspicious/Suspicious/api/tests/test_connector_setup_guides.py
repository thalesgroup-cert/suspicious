"""Every built-in connector ships a SETUP.md, and the connector API returns it for the connector page."""
import re
import tempfile
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import Group, User
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

import connectors
from api.views.connectors import _setup_guide

CONTRIB = Path(connectors.__file__).parent / "contrib"
HEADINGS = ["What it needs", "Get it", "Settings", "Check it"]


def _folders():
    return sorted(p.parent for p in CONTRIB.glob("*/connector.py"))


class GuideFilesTests(TestCase):
    def test_every_built_in_connector_has_a_guide_with_the_four_headings_in_order(self):
        self.assertGreater(len(_folders()), 20)
        for folder in _folders():
            with self.subTest(connector=folder.name):
                guide = folder / "SETUP.md"
                self.assertTrue(guide.is_file(), "no SETUP.md")
                text = guide.read_text(encoding="utf-8")
                self.assertEqual(re.findall(r"^## (.+)$", text, re.M), HEADINGS)
                for section in re.split(r"^## .+$", text, flags=re.M)[1:]:
                    self.assertTrue(section.strip(), "an empty section")


@override_settings(ROOT_URLCONF="suspicious.urls")
class GuideApiTests(TestCase):
    def test_the_connector_list_returns_each_guide(self):
        user = User.objects.create_user("cert", "c@x.io", "pw-12345")
        user.groups.add(Group.objects.get_or_create(name="CERT")[0])
        client = APIClient()
        client.force_authenticate(user)
        rows = {c["name"]: c for c in client.get("/api/connectors/").json()["connectors"]}
        self.assertEqual(rows["cortex"]["setup_guide"], (CONTRIB / "cortex" / "SETUP.md").read_text(encoding="utf-8"))


class UnreadableGuideTests(SimpleTestCase):
    def test_a_guide_that_is_not_utf8_is_left_out(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "SETUP.md").write_bytes(b"## caf\xe9")
            with mock.patch("api.views.connectors.inspect.getfile", return_value=f"{folder}/connector.py"):
                self.assertEqual(_setup_guide(object), "")
