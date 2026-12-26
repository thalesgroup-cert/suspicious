"""Single sign-on reads its settings at each sign-in."""
from unittest import mock

from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from api.views import oidc

CFG = {"server_url": "https://idp.example", "client_id": "suspicious", "client_secret": "made-up"}


def doc(url, **kwargs):
    base = url.split("/.well-known")[0]
    return mock.Mock(json=mock.Mock(return_value={"authorization_endpoint": base + "/auth"}))


class OidcConfigTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()

    def test_the_button_is_offered_only_when_all_three_are_set(self):
        for cfg, enabled in (({}, False), ({**CFG, "client_secret": ""}, False), (CFG, True)):
            cache.clear()
            with self.subTest(cfg=cfg), mock.patch.object(oidc, "get_section", return_value=cfg), \
                    mock.patch.object(oidc, "plain_section", return_value=cfg):
                res = self.client.get("/api/oidc/status/")
                self.assertEqual((res.status_code, res.data), (200, {"enabled": enabled}))

    def test_a_changed_provider_is_used_at_the_next_sign_in(self):
        with mock.patch.object(oidc.requests, "get", side_effect=doc):
            for server in ("https://idp.example", "https://other.example"):
                with mock.patch.object(oidc, "get_section", return_value={**CFG, "server_url": server}):
                    res = self.client.get("/api/oidc/login/")
                    self.assertTrue(res["Location"].startswith(server + "/auth?"), res["Location"])

    def test_nothing_configured_returns_to_the_login_page(self):
        with mock.patch.object(oidc, "get_section", side_effect=RuntimeError("store down")):
            self.assertIn("provider_unavailable", self.client.get("/api/oidc/login/")["Location"])
