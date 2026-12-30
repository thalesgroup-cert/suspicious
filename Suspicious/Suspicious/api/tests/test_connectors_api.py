from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from rest_framework.test import APITestCase

from connectors.models import ConnectorDelivery, ConnectorState
from connectors.registry import ConnectorRegistry
from connectors.tests.dummy import DummyConnector


def make_registry():
    registry = ConnectorRegistry()
    registry.register(DummyConnector)
    return registry


class ConnectorsApiTest(APITestCase):
    def setUp(self):
        self.registry = make_registry()
        for target in (
            "api.views.connectors.registry",
            "connectors.delivery.registry",
        ):
            patcher = mock.patch(target, self.registry)
            patcher.start()
            self.addCleanup(patcher.stop)
        user = get_user_model().objects.create_user(username="admin", password="x")
        user.groups.add(Group.objects.get_or_create(name="Admin")[0])
        self.client.force_authenticate(user)

    def test_list_includes_manifest_and_state(self):
        ConnectorState.objects.create(name="dummy", enabled=True)
        response = self.client.get("/api/connectors/")
        self.assertEqual(response.status_code, 200)
        [item] = [c for c in response.json()["connectors"] if c["name"] == "dummy"]
        self.assertTrue(item["enabled"])
        self.assertEqual(item["version"], "0.0.1")
        self.assertEqual(item["config_schema"][0]["key"], "url")

    def test_list_carries_the_circuit_breaker_state(self):
        with mock.patch("api.views.connectors.breaker_state", return_value={"state": "open", "since": "2026-12-01T10:00:00+00:00"}):
            response = self.client.get("/api/connectors/")
        [item] = [c for c in response.json()["connectors"] if c["name"] == "dummy"]
        self.assertEqual(item["breaker"], "open")
        self.assertEqual(item["breaker_since"], "2026-12-01T10:00:00+00:00")

    def test_list_forbidden_for_plain_user(self):
        plain = get_user_model().objects.create_user(username="u", password="x")
        self.client.force_authenticate(plain)
        self.assertEqual(self.client.get("/api/connectors/").status_code, 403)

    def test_patch_toggles_enabled(self):
        response = self.client.patch(
            "/api/connectors/dummy/", {"enabled": True}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(ConnectorState.objects.get(name="dummy").enabled)

    def test_patch_rejects_non_boolean(self):
        response = self.client.patch(
            "/api/connectors/dummy/", {"enabled": "yes"}, format="json"
        )
        self.assertEqual(response.status_code, 400)

    def test_unknown_connector_404(self):
        self.assertEqual(
            self.client.patch("/api/connectors/nope/", {"enabled": True},
                              format="json").status_code,
            404,
        )

    def test_config_get_masks_secrets(self):
        with mock.patch(
            "api.views.connectors.get_section",
            return_value={"url": "http://x", "api_key": "topsecret"},
        ):
            response = self.client.get("/api/connectors/dummy/config/")
        self.assertEqual(response.json()["config"]["api_key"], "********")
        self.assertEqual(response.json()["config"]["url"], "http://x")

    def test_config_put_writes_secret_to_vault(self):
        from settings.models import RuntimeConfig
        with mock.patch("api.views.connectors.set_secret") as set_secret:
            response = self.client.put(
                "/api/connectors/dummy/config/",
                {"url": "http://x", "api_key": "topsecret"}, format="json",
            )
        self.assertEqual(response.status_code, 200)
        set_secret.assert_called_once_with(
            "integrations.dummy.api_key", "topsecret"
        )
        row = RuntimeConfig.objects.get(key="integrations.dummy")
        self.assertNotIn("api_key", row.value)
        self.assertEqual(row.value["url"], "http://x")
        self.assertEqual(response.json()["config"]["api_key"], "********")

    def test_config_put_writes_nested_secret_to_vault(self):
        from settings.models import RuntimeConfig
        with mock.patch("api.views.connectors.set_secret") as set_secret:
            response = self.client.put(
                "/api/connectors/dummy/config/",
                {"url": "http://x", "nested": {"deep": {"token": "s3cr3t"}}},
                format="json",
            )
        self.assertEqual(response.status_code, 200)
        set_secret.assert_called_once_with(
            "integrations.dummy.nested.deep.token", "s3cr3t"
        )
        row = RuntimeConfig.objects.get(key="integrations.dummy")
        self.assertNotIn("token", row.value.get("nested", {}).get("deep", {}))
        self.assertEqual(
            response.json()["config"]["nested"]["deep"]["token"], "********"
        )

    def test_config_put_skips_masked_secret(self):
        with mock.patch("api.views.connectors.set_secret") as set_secret:
            response = self.client.put(
                "/api/connectors/dummy/config/",
                {"url": "http://x", "api_key": "********"}, format="json",
            )
        self.assertEqual(response.status_code, 200)
        set_secret.assert_not_called()

    def test_config_put_secret_store_unavailable_returns_409(self):
        from suspicious.secrets import SecretStoreUnavailable
        with mock.patch("api.views.connectors.set_secret",
                        side_effect=SecretStoreUnavailable("no vault")):
            response = self.client.put(
                "/api/connectors/dummy/config/",
                {"url": "http://x", "api_key": "topsecret"}, format="json",
            )
        self.assertEqual(response.status_code, 409)
        self.assertIn("api_key", response.json()["errors"])

    def test_config_put_stores_the_secret_encrypted_when_there_is_no_vault(self):
        import os
        from cryptography.fernet import Fernet
        from settings.models import StoredSecret
        from suspicious import secrets as sec
        sec._CACHE.clear()
        self.addCleanup(sec._CACHE.clear)
        with mock.patch.dict(os.environ, {"VAULT_ADDR": "", "SECRETS_MASTER_KEY": Fernet.generate_key().decode()}):
            response = self.client.put(
                "/api/connectors/dummy/config/",
                {"url": "http://x", "api_key": "topsecret"}, format="json",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["config"]["api_key"], "********")
            self.assertEqual(sec.get_secret("integrations.dummy.api_key"), "topsecret")
        row = StoredSecret.objects.get(key="integrations.dummy.api_key")
        self.assertNotIn("topsecret", row.ciphertext)

    def test_config_put_secret_write_failure_returns_502(self):
        with mock.patch("api.views.connectors.set_secret",
                        side_effect=RuntimeError("permission denied")):
            response = self.client.put(
                "/api/connectors/dummy/config/",
                {"url": "http://x", "api_key": "topsecret"}, format="json",
            )
        self.assertEqual(response.status_code, 502)
        self.assertIn("api_key", response.json()["errors"])

    def test_config_put_no_vault_write_when_validation_fails(self):
        with mock.patch("api.views.connectors.set_secret") as set_secret:
            response = self.client.put(
                "/api/connectors/dummy/config/",
                {"api_key": "topsecret"}, format="json",
            )
        self.assertEqual(response.status_code, 400)
        set_secret.assert_not_called()

    def test_config_put_writes_runtimeconfig(self):
        from settings.models import RuntimeConfig
        response = self.client.put(
            "/api/connectors/dummy/config/", {"url": "http://new"}, format="json",
        )
        self.assertEqual(response.status_code, 200)
        row = RuntimeConfig.objects.get(key="integrations.dummy")
        self.assertEqual(row.value["url"], "http://new")

    def test_config_put_validates_required(self):
        response = self.client.put(
            "/api/connectors/dummy/config/", {}, format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_config_put_refuses_a_bad_url_naming_the_field_not_the_value(self):
        from settings.models import RuntimeConfig
        for value in ("file:///etc/passwd", "ftp://x/y", "javascript:alert(1)",
                      "http://user:pw@host", "http:///no-host", " http://x", "http://x/ ",
                      "http://x\ty", "http://x/a\r\nHost: y", "http://x/\n", "\x01http://evil",
                      "http://host\x00x", "http://ho st", "http://x/\x7f"):
            with self.subTest(value=value):
                response = self.client.put(
                    "/api/connectors/dummy/config/", {"url": "http://ok", "ui_url": value}, format="json",
                )
                self.assertEqual(response.status_code, 400)
                self.assertEqual(list(response.json()["errors"]), ["ui_url"])
                self.assertNotIn(value, response.content.decode())
        self.assertFalse(RuntimeConfig.objects.exists())

    def test_config_put_accepts_valid_urls_and_an_empty_optional_one(self):
        for url, ui_url in (("http://ai_inference:8090", "https://x/y"), ("https://x/y", "")):
            with self.subTest(url=url):
                response = self.client.put(
                    "/api/connectors/dummy/config/", {"url": url, "ui_url": ui_url}, format="json",
                )
                self.assertEqual(response.status_code, 200)

    def test_the_test_endpoint_fails_cleanly_on_a_bad_saved_url(self):
        ConnectorState.objects.create(name="dummy", enabled=True)
        with mock.patch.object(
            self.registry, "instantiate", return_value=DummyConnector({"url": "http://user:pw@host"})
        ), mock.patch.object(DummyConnector, "health_check") as health:
            response = self.client.post("/api/connectors/dummy/test/")
        health.assert_not_called()
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["ok"])
        self.assertIn("'url'", response.json()["detail"])
        self.assertNotIn("pw", response.json()["detail"])
        self.assertFalse(ConnectorState.objects.get(name="dummy").last_health_ok)

    def test_test_endpoint_runs_health_check(self):
        ConnectorState.objects.create(name="dummy", enabled=True)
        with mock.patch.object(
            self.registry, "instantiate", return_value=DummyConnector({"url": "http://x"})
        ):
            response = self.client.post("/api/connectors/dummy/test/")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["ok"])
        state = ConnectorState.objects.get(name="dummy")
        self.assertTrue(state.last_health_ok)

    def test_test_endpoint_says_when_a_ui_saved_secret_masks_settings(self):
        ConnectorState.objects.create(name="dummy", enabled=True)
        with mock.patch.object(
            self.registry, "instantiate", return_value=DummyConnector({"url": "http://x"})
        ), mock.patch("api.views.connectors.ui_overrides", return_value=["api_key"]) as overrides:
            response = self.client.post("/api/connectors/dummy/test/")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["ok"])
        self.assertIn("saved in the UI", response.json()["detail"])
        self.assertIn("api_key", response.json()["detail"])
        overrides.assert_called_once_with(["integrations.dummy.api_key", "integrations.dummy.nested.deep.token"])

    def test_test_endpoint_detail_is_unchanged_without_an_override(self):
        ConnectorState.objects.create(name="dummy", enabled=True)
        with mock.patch.object(
            self.registry, "instantiate", return_value=DummyConnector({"url": "http://x"})
        ), mock.patch("api.views.connectors.ui_overrides", return_value=[]):
            detail = self.client.post("/api/connectors/dummy/test/").json()["detail"]
        self.assertNotIn("saved in the UI", detail)

    def test_deliveries_paginated(self):
        for _ in range(3):
            ConnectorDelivery.objects.create(
                connector="dummy", event="case_finalised", status="success"
            )
        response = self.client.get("/api/connectors/dummy/deliveries/?limit=2")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["results"]), 2)


def _analysis_connector(name):
    from connectors.base import Connector, ConnectorManifest, HealthStatus, PROVIDER_KIND_ANALYSIS

    return type(
        f"Analysis_{name}",
        (Connector,),
        {"manifest": ConnectorManifest(
            name=name, version="0.0.1", description="analysis fixture",
            provides=PROVIDER_KIND_ANALYSIS,
        ), "health_check": lambda self: HealthStatus(ok=True)},
    )


class AnalysisGuardTests(APITestCase):
    def setUp(self):
        self.registry = ConnectorRegistry()
        self.registry.register(_analysis_connector("eng_a"))
        self.registry.register(_analysis_connector("eng_b"))
        self.registry.register(DummyConnector)
        for target in ("api.views.connectors.registry", "connectors.delivery.registry"):
            patcher = mock.patch(target, self.registry)
            patcher.start()
            self.addCleanup(patcher.stop)
        user = get_user_model().objects.create_user(username="admin", password="x")
        user.groups.add(Group.objects.get_or_create(name="Admin")[0])
        self.client.force_authenticate(user)
        ConnectorState.objects.create(name="eng_a", enabled=True)
        ConnectorState.objects.create(name="eng_b", enabled=False)

    def _patch(self, name, body):
        return self.client.patch(f"/api/connectors/{name}/", body, format="json")

    def _enabled(self, name):
        return ConnectorState.objects.get(name=name).enabled

    def test_disabling_the_only_enabled_analysis_connector_is_409(self):
        response = self._patch("eng_a", {"enabled": False})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "last_analysis_connector")
        self.assertEqual(response.json()["detail"], (
            "eng_a is the last enabled analysis connector. Disabling it stops all new "
            "analysis from that connector: new cases get no analysis until an analysis "
            "connector is enabled. Disable it anyway?"))
        self.assertTrue(self._enabled("eng_a"))

    def test_force_true_disables_it(self):
        response = self._patch("eng_a", {"enabled": False, "force": True})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(self._enabled("eng_a"))

    def test_disabling_one_of_two_needs_no_force(self):
        ConnectorState.objects.filter(name="eng_b").update(enabled=True)
        self.assertEqual(self._patch("eng_a", {"enabled": False}).status_code, 200)

    def test_force_must_be_boolean_true(self):
        for bad in ("false", 1, "true"):
            response = self._patch("eng_a", {"enabled": False, "force": bad})
            self.assertEqual(response.status_code, 409, bad)
        self.assertTrue(self._enabled("eng_a"))

    def test_disabling_an_already_disabled_connector_is_a_noop(self):
        self.assertEqual(self._patch("eng_b", {"enabled": False}).status_code, 200)

    def test_enabling_an_analysis_connector_ignores_force_and_the_kind_cap(self):
        response = self._patch("eng_b", {"enabled": True, "force": False})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self._enabled("eng_b"))

    def test_a_plain_connector_is_never_guarded(self):
        ConnectorState.objects.create(name="dummy", enabled=True)
        self.assertEqual(self._patch("dummy", {"enabled": False}).status_code, 200)


class InertEngineGuardTests(APITestCase):
    """An enabled but unconfirmed fixture engine analyses nothing, so it is not a fallback."""

    def setUp(self):
        from connectors.contrib.fixture.connector import FixtureEngineConnector

        self.registry = ConnectorRegistry()
        self.registry.register(_analysis_connector("eng_a"))
        self.registry.register(FixtureEngineConnector)
        for target in ("api.views.connectors.registry", "connectors.delivery.registry"):
            patcher = mock.patch(target, self.registry)
            patcher.start()
            self.addCleanup(patcher.stop)
        user = get_user_model().objects.create_user(username="admin", password="x")
        user.groups.add(Group.objects.get_or_create(name="Admin")[0])
        self.client.force_authenticate(user)
        ConnectorState.objects.create(name="eng_a", enabled=True)
        ConnectorState.objects.create(name="fixture_engine", enabled=True)

    def _confirm(self, value):
        patcher = mock.patch("settings.config.get_section", return_value={"confirm_fixture": value})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_unconfirmed_fixture_does_not_count(self):
        self._confirm(False)
        response = self.client.patch("/api/connectors/eng_a/", {"enabled": False}, format="json")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "last_analysis_connector")

    def test_confirmed_fixture_counts(self):
        self._confirm(True)
        response = self.client.patch("/api/connectors/eng_a/", {"enabled": False}, format="json")
        self.assertEqual(response.status_code, 200)

    def test_enabled_unconfirmed_fixture_status_is_partial(self):
        self._confirm(False)
        items = {c["name"]: c for c in self.client.get("/api/connectors/").json()["connectors"]}
        self.assertEqual(items["fixture_engine"]["status"], "partial")
        self.assertEqual(items["eng_a"]["status"], "connected")


class MailAiEngineGuardTests(APITestCase):
    """ai_model is an analysis connector that covers only mail_archive: it is never the fallback
    for a general-purpose engine, and disabling it never needs force."""

    def setUp(self):
        from connectors.contrib.ai_model.connector import AiModelConnector

        self.registry = ConnectorRegistry()
        self.registry.register(_analysis_connector("cortex"))
        self.registry.register(_analysis_connector("eng_b"))
        self.registry.register(AiModelConnector)
        for target in ("api.views.connectors.registry", "connectors.delivery.registry"):
            patcher = mock.patch(target, self.registry)
            patcher.start()
            self.addCleanup(patcher.stop)
        user = get_user_model().objects.create_user(username="admin", password="x")
        user.groups.add(Group.objects.get_or_create(name="Admin")[0])
        self.client.force_authenticate(user)
        ConnectorState.objects.create(name="cortex", enabled=True)
        ConnectorState.objects.create(name="eng_b", enabled=False)
        ConnectorState.objects.create(name="ai_model", enabled=True)

    def _patch(self, name, body):
        return self.client.patch(f"/api/connectors/{name}/", body, format="json")

    def _enabled(self, name):
        return ConnectorState.objects.get(name=name).enabled

    def test_disabling_cortex_with_only_ai_model_left_is_409(self):
        response = self._patch("cortex", {"enabled": False})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "last_analysis_connector")
        self.assertTrue(self._enabled("cortex"))

    def test_disabling_cortex_with_only_ai_model_left_is_fine_when_forced(self):
        self.assertEqual(self._patch("cortex", {"enabled": False, "force": True}).status_code, 200)
        self.assertFalse(self._enabled("cortex"))
        self.assertTrue(self._enabled("ai_model"))

    def test_disabling_cortex_with_another_general_engine_needs_no_force(self):
        ConnectorState.objects.filter(name="eng_b").update(enabled=True)
        self.assertEqual(self._patch("cortex", {"enabled": False}).status_code, 200)

    def test_disabling_ai_model_needs_no_force(self):
        self.assertEqual(self._patch("ai_model", {"enabled": False}).status_code, 200)
        self.assertFalse(self._enabled("ai_model"))

    def test_disabling_ai_model_alone_needs_no_force(self):
        ConnectorState.objects.filter(name="cortex").update(enabled=False)
        self.assertEqual(self._patch("ai_model", {"enabled": False}).status_code, 200)

    def test_enabling_ai_model_beside_cortex_is_fine(self):
        ConnectorState.objects.filter(name="ai_model").update(enabled=False)
        self.assertEqual(self._patch("ai_model", {"enabled": True}).status_code, 200)
        self.assertTrue(self._enabled("ai_model"))
