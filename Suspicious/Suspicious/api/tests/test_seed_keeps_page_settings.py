"""A value changed on the connector page survives seed_config, which every deploy runs."""
from io import StringIO
from unittest import mock

from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from rest_framework.test import APIClient

from settings.config import get_section
from settings.models import RuntimeConfig

FILE = {
    "integrations.misp": {"default_tags": {"tlp": "clear"}, "instances": {
        "primary": {"url": "http://file.example", "ssl_verify": False},
        "secondary": {"url": "http://second.example", "ssl_verify": False}}},
    "integrations.watcher": {"url": "https://watcher.example", "timeout": 10},
}


class SeedKeepsPageSettingsTest(TestCase):
    def setUp(self):
        cache.clear()
        self.file = {k: dict(v) for k, v in FILE.items()}
        patch = mock.patch("settings.management.commands.seed_config.settings_get",
                           side_effect=lambda key, default=None: self.file.get(key, default))
        patch.start()
        self.addCleanup(patch.stop)
        user = User.objects.create_user("seed-admin", password="x")
        user.groups.add(Group.objects.get_or_create(name="Admin")[0])
        self.client = APIClient()
        self.client.force_authenticate(user)
        self._seed()

    def _seed(self) -> str:
        out = StringIO()
        call_command("seed_config", stdout=out)
        cache.clear()
        return out.getvalue()

    def _save(self, **primary):
        """As the drawer does: the loaded section, with the edited fields."""
        section = get_section("integrations.misp")
        section["instances"]["primary"].pop("api_key", None)
        section["instances"]["secondary"].pop("api_key", None)
        section["instances"]["primary"].update(primary)
        r = self.client.put("/api/connectors/misp/config/", section, format="json")
        self.assertEqual(r.status_code, 200, r.content)
        cache.clear()

    def _primary(self):
        return get_section("integrations.misp")["instances"]["primary"]

    def test_a_changed_field_survives_and_is_named_without_its_value(self):
        self._save(url="https://page.example")
        out = self._seed()
        self.assertEqual(self._primary()["url"], "https://page.example")
        self.assertIn("integrations.misp: instances.primary.url", out)
        self.assertNotIn("page.example", out)

    def test_fields_nobody_changed_keep_following_the_file(self):
        self._save(url="https://page.example")
        self.file["integrations.misp"] = {"default_tags": {"tlp": "red"}, "instances": {
            "primary": {"url": "http://file.example", "ssl_verify": True}}}
        self._seed()
        section = get_section("integrations.misp")
        self.assertEqual((section["default_tags"]["tlp"], self._primary()["ssl_verify"],
                          self._primary()["url"]), ("red", True, "https://page.example"))

    def test_the_file_takes_the_field_back_once_it_holds_the_same_value(self):
        self._save(url="https://page.example")
        self.file["integrations.misp"] = {"instances": {"primary": {"url": "https://page.example"}}}
        self.assertNotIn("instances.primary.url", self._seed())
        self.file["integrations.misp"] = {"instances": {"primary": {"url": "https://later.example"}}}
        self._seed()
        self.assertEqual(self._primary()["url"], "https://later.example")

    def test_a_removed_second_server_stays_removed_and_can_be_added_again(self):
        put = lambda secondary: self.client.put("/api/connectors/misp/config/", {"instances": {
            "primary": {"url": "http://file.example"}, "secondary": secondary}}, format="json")
        put(None)
        cache.clear()
        self._seed()
        self.assertIsNone(get_section("integrations.misp")["instances"]["secondary"])
        put({"url": "https://again.example"})
        cache.clear()
        self._seed()
        self.assertEqual(get_section("integrations.misp")["instances"]["secondary"]["url"], "https://again.example")

    def test_saving_without_changing_anything_pins_nothing(self):
        self._save()
        self.assertEqual(RuntimeConfig.objects.get(key="integrations.misp").page_values, {})

    def test_an_empty_box_nobody_filled_pins_nothing(self):
        self.client.put("/api/connectors/watcher/config/",
                        {"url": "https://watcher.example", "timeout": 10, "api_key": "", "note": ""}, format="json")
        self.assertEqual(RuntimeConfig.objects.get(key="integrations.watcher").page_values, {})
