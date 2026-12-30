"""The analysis options saved on the Settings page are what the application reads."""
from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from rest_framework.test import APIClient

from settings.config import get_config
from settings.models import RuntimeConfig, SettingChange
from settings.options import OPTIONS, default_of

BASE = "/api/settings/analysis/"
KEY = "url_analysis.max_per_domain"


def _client(name, group=None):
    user = User.objects.create_user(name, password="x")
    if group:
        user.groups.add(Group.objects.get_or_create(name=group)[0])
    client = APIClient()
    client.force_authenticate(user)
    return client


class AnalysisOptionApiTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = _client("cfg-admin", "Admin")

    def _put(self, value, key=KEY):
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.put(f"{BASE}{key}/", {"value": value}, format="json")

    def _state(self, key):
        res = self.client.get(BASE)
        self.assertEqual(res.status_code, 200)
        return next(o for o in res.data["options"] if o["key"] == key)

    def test_the_list_has_every_option_with_its_default(self):
        options = self.client.get(BASE).data["options"]
        self.assertEqual([o["key"] for o in options], list(OPTIONS))
        state = self._state(KEY)
        self.assertEqual((state["value"], state["default"], state["changed"], state["last_change"]), (5, 5, False, None))

    def test_save_is_what_the_application_reads_and_is_recorded(self):
        get_config(KEY)  # cached before the save
        res = self._put(3)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(get_config(KEY), 3)
        self.assertTrue(res.data["changed"])
        self.assertEqual(res.data["last_change"]["user"], "cfg-admin")
        change = SettingChange.objects.get()
        self.assertEqual((change.key, change.old_value, change.new_value, change.reset), (KEY, 5, 3, False))

    def test_reset_goes_back_to_the_default(self):
        self._put(3)
        with self.captureOnCommitCallbacks(execute=True):
            res = self.client.delete(f"{BASE}{KEY}/")
        self.assertEqual(res.status_code, 200)
        self.assertFalse(RuntimeConfig.objects.filter(key=KEY).exists())
        self.assertEqual(get_config(KEY, 5), default_of(OPTIONS[KEY]))
        self.assertFalse(res.data["changed"])
        self.assertTrue(res.data["last_change"]["reset"])
        self.assertEqual(SettingChange.objects.count(), 2)

    def test_a_reset_of_an_unchanged_option_records_nothing(self):
        self.assertEqual(self.client.delete(f"{BASE}{KEY}/").status_code, 200)
        self.assertFalse(SettingChange.objects.exists())

    def test_refused_value_changes_nothing(self):
        for body in ({"value": 0}, {}):
            res = self.client.put(f"{BASE}{KEY}/", body, format="json")
            self.assertEqual(res.status_code, 400)
            self.assertIn("error", res.data)
        self.assertEqual(self.client.put(f"{BASE}{KEY}/", [1], format="json").status_code, 400)
        self.assertFalse(RuntimeConfig.objects.exists())
        self.assertFalse(SettingChange.objects.exists())

    def test_unknown_key_is_refused(self):
        self.assertEqual(self._put("x", "database.password").status_code, 404)
        self.assertEqual(self.client.delete(f"{BASE}database.password/").status_code, 404)
        self.assertFalse(RuntimeConfig.objects.exists())

    def test_cert_may_and_others_may_not(self):
        self.assertEqual(_client("cfg-cert", "CERT").get(BASE).status_code, 200)
        other = _client("cfg-user")
        self.assertEqual(other.get(BASE).status_code, 403)
        self.assertEqual(other.put(f"{BASE}{KEY}/", {"value": 3}, format="json").status_code, 403)
        self.assertEqual(other.delete(f"{BASE}{KEY}/").status_code, 403)

    def test_a_wrong_stored_value_does_not_break_the_page(self):
        RuntimeConfig.objects.create(key=KEY, value="many")
        RuntimeConfig.objects.create(key="analysis.reuse_hours", value={"url": 24})
        self.assertEqual(self._state(KEY)["value"], "many")
        self.assertEqual(self._state("analysis.reuse_hours")["value"], {"url": 24, "domain": 0, "ip": 0, "hash": 0})

    def test_a_row_written_outside_the_page_has_no_last_change(self):
        RuntimeConfig.objects.create(key=KEY, value=7)
        state = self._state(KEY)
        self.assertEqual((state["value"], state["changed"], state["last_change"]), (7, True, None))

    def test_nobody_is_named_for_a_value_changed_outside_the_page(self):
        self._put(3)
        row = RuntimeConfig.objects.get(key=KEY)
        row.value = 50
        row.save()
        self.assertIsNone(self._state(KEY)["last_change"])
        row.delete()
        self.assertIsNone(self._state(KEY)["last_change"])

    def test_seeding_keeps_a_saved_option(self):
        self._put(3)
        call_command("seed_config", verbosity=0, stdout=open("/dev/null", "w"))
        cache.clear()
        self.assertEqual(get_config(KEY), 3)
