"""What the connector page saves and switches is what the connector does."""
from unittest import mock

from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from connectors.models import ConnectorState
from settings.config import get_section
from settings.models import RuntimeConfig


def _state(name, enabled):
    ConnectorState.objects.update_or_create(name=name, defaults={"enabled": enabled})


def _row(key, value):
    RuntimeConfig.objects.create(scope="backend", key=key, value=value)


class SavedSettingsTests(TestCase):
    def setUp(self):
        cache.clear()
        user = User.objects.create_user("cfg-admin", password="x")
        user.groups.add(Group.objects.get_or_create(name="Admin")[0])
        self.client = APIClient()
        self.client.force_authenticate(user)
        # As seed_config leaves them: the parent row and one row per MISP instance.
        old = {"url": "http://old.example", "ssl_verify": False, "ssl_ca_certs": "/ca"}
        _row("integrations.misp", {"default_tags": {"tlp": "amber"}, "instances": {"primary": dict(old)}})
        _row("integrations.misp.instances.primary", dict(old))

    def _save_misp(self):
        with mock.patch("api.views.connectors.set_secret"):
            r = self.client.put("/api/connectors/misp/config/", {"instances": {
                "primary": {"url": "https://new.example", "ssl_verify": True, "api_key": "k"}}}, format="json")
        self.assertEqual(r.status_code, 200, r.content)

    def test_misp_pushes_and_tests_go_to_the_saved_address(self):
        from connectors.contrib.misp.config_loader import load_misp_settings
        from connectors.registry import registry
        self._save_misp()
        with mock.patch("settings.config.get_secret", return_value="k"):
            primary = load_misp_settings().suspicious
            with mock.patch("connectors.contrib.misp.connector.make_session") as session:
                registry.instantiate("misp").health_check()
        self.assertEqual((str(primary.url).rstrip("/"), primary.ssl_verify, primary.key), ("https://new.example", True, "k"))
        self.assertEqual(session.return_value.get.call_args.args[0], "https://new.example/servers/getVersion")
        self.assertIs(session.return_value.get.call_args.kwargs["verify"], True)

    def test_saving_keeps_the_settings_the_page_does_not_show(self):
        self._save_misp()
        section = get_section("integrations.misp")
        self.assertEqual(section["default_tags"], {"tlp": "amber"})
        self.assertEqual(section["instances"]["primary"]["ssl_ca_certs"], "/ca")
        self.assertNotIn("api_key", RuntimeConfig.objects.get(key="integrations.misp").value["instances"]["primary"])

    def test_a_cleared_second_misp_is_skipped_instead_of_breaking_the_push(self):
        from connectors.contrib.misp.config_loader import load_misp_settings
        for secondary in ({"url": ""}, None):
            with mock.patch("api.views.connectors.set_secret"):
                r = self.client.put("/api/connectors/misp/config/", {"instances": {
                    "primary": {"url": "https://new.example"}, "secondary": secondary}}, format="json")
            self.assertEqual(r.status_code, 200, r.content)
            loaded = load_misp_settings()
            self.assertIsNone(loaded.security, secondary)
            self.assertIn("new.example", str(loaded.suspicious.url))

    def test_a_secret_from_the_settings_file_is_never_written_to_the_database(self):
        def from_file(key, default=None):
            return {"host": "chroma", "token": "s3cret"} if key == "integrations.chromadb" else default

        with mock.patch("settings.config.settings_get", side_effect=from_file):
            r = self.client.put("/api/connectors/chromadb/config/", {}, format="json")
        self.assertEqual(r.status_code, 200, r.content)
        self.assertEqual(RuntimeConfig.objects.get(key="integrations.chromadb").value, {"host": "chroma"})


class SwitchTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_watcher_syncs_without_a_second_flag_in_the_settings_file(self):
        from connectors.contrib.watcher.sync import get_watcher_config
        _row("integrations.watcher", {"enabled": False, "url": "https://watcher.example"})
        with mock.patch("settings.config.get_secret", return_value="k"):
            self.assertIsNotNone(get_watcher_config())

    def test_thehive_follows_the_connector_switch_and_needs_an_address_and_key(self):
        from connectors.contrib.thehive.ready import thehive_ready
        _row("integrations.thehive", {"enabled": False, "url": "https://hive.example"})
        for enabled, key, want in [(True, "k", True), (False, "k", False), (True, "", False)]:
            _state("thehive", enabled)
            with mock.patch("settings.config.get_secret", return_value=key), \
                 mock.patch("settings.config.settings_get", return_value=""):
                self.assertIs(thehive_ready(), want, (enabled, key))

    def test_a_case_comment_reaches_thehive_when_the_connector_is_on(self):
        from connectors.contrib.thehive import comments
        case = mock.Mock(thehive_alert_id="~1")
        comment = mock.Mock(body="b", is_internal=False)
        comment.author.email = "a@cert.example"
        _row("integrations.thehive", {"url": "https://hive.example"})
        with mock.patch("settings.config.get_secret", return_value="k"), \
             mock.patch.object(comments, "add_comment_to_item") as add:
            _state("thehive", False)
            comments.sync_case_comment_to_thehive(case, comment)
            add.assert_not_called()
            _state("thehive", True)
            comments.sync_case_comment_to_thehive(case, comment)
        add.assert_called_once()
