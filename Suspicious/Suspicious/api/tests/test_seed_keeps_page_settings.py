"""A value changed on the connector page survives seed_config, which every deploy runs."""
import copy
from io import StringIO
from unittest import mock

from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.core.management import call_command
from django.db import connection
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
        self.file = copy.deepcopy(FILE)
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
        def put(secondary):
            return self.client.put("/api/connectors/misp/config/", {"instances": {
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

    def test_a_save_that_sends_only_the_changed_field_is_accepted_and_answers_with_the_whole_section(self):
        r = self.client.put("/api/connectors/misp/config/",
                            {"instances": {"primary": {"ssl_verify": True}}}, format="json")
        self.assertEqual(r.status_code, 200, r.content)
        self.assertEqual(r.json()["config"]["instances"]["primary"]["url"], "http://file.example")
        self.assertEqual(RuntimeConfig.objects.get(key="integrations.misp").page_values,
                         {"instances.primary.ssl_verify": True})

    def test_a_required_field_cannot_be_emptied(self):
        r = self.client.put("/api/connectors/misp/config/", {"instances": {"primary": {"url": ""}}}, format="json")
        self.assertEqual(r.status_code, 400, r.content)

    def test_changes_are_measured_against_the_row_not_a_cached_copy(self):
        get_section("integrations.watcher")  # now cached with timeout 10
        RuntimeConfig.objects.filter(key="integrations.watcher").update(
            value={"url": "https://watcher.example", "timeout": 30})
        self.client.put("/api/connectors/watcher/config/", {"verify_ssl": False}, format="json")
        row = RuntimeConfig.objects.get(key="integrations.watcher")
        self.assertEqual((row.value["timeout"], row.page_values), (30, {"verify_ssl": False}))

    def test_a_removed_server_stays_removed_when_the_file_drops_it_too(self):
        from connectors.contrib.misp.config_loader import instance_section
        self.client.put("/api/connectors/misp/config/", {"instances": {"secondary": None}}, format="json")
        del self.file["integrations.misp"]["instances"]["secondary"]
        cache.clear()
        self._seed()
        self.assertEqual(instance_section("secondary"), {})


class PageValuesRowTest(TestCase):
    def test_a_record_follows_a_later_value_saved_from_the_page(self):
        from settings.page_values import record
        self.assertEqual(record({"a": "B"}, {"a": "C"}, {"a": "C"}), {"a": "C"})

    def test_a_process_of_the_previous_release_can_still_insert_a_row(self):
        with connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO settings_runtimeconfig (scope, key, value, updated_at) VALUES (%s, %s, %s, %s)",
                ["backend", "integrations.ai_model", "{}", "2026-12-24 00:00:00"])
        self.assertEqual(RuntimeConfig.objects.get(key="integrations.ai_model").page_values, {})

    def test_an_emptied_admin_box_means_nothing_kept(self):
        from settings.admin import RuntimeConfigForm
        form = RuntimeConfigForm(data={"scope": "backend", "key": "x.y", "value": '"v"', "page_values": ""})
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.save().page_values, {})
