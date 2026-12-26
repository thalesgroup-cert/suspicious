"""Sign-in settings: superusers only, secrets write-only and tied to their server."""
import copy
from unittest import mock

import ldap
from django.core.management import call_command
from django.test import TestCase

from api.tests.test_mailboxes import SecretStoreMixin, client_for
from settings.config import get_section
from settings.models import SettingChange
from suspicious import _config_common

URL = "/api/settings/sign-in/"
LDAP = {"server_uri": "ldaps://dir.example", "bind_dn": "cn=robot", "base_dn": "o=x",
        "filter": "(uid=%(user)s)", "verify_ssl": True, "ca_certificate": ""}
OIDC = {"server_url": "https://idp.example", "client_id": "suspicious", "scopes": "openid email profile",
        "redirect_uri": "", "ca_certificate": ""}


class SignInTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.file = _config_common.load_shipped_defaults()
        patcher = mock.patch("suspicious._config_common.load_settings", lambda: self.file)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = client_for("root", is_superuser=True)

    def put(self, **body):
        return self.root.put(URL, body, format="json")

    def test_only_superusers_reach_it(self):
        admin = client_for("adm", "Admin")
        for res in (admin.get(URL), admin.put(URL, {}, format="json"), admin.post(URL + "test/ldap/", {}, format="json")):
            self.assertEqual(res.status_code, 403)

    def test_saves_and_never_returns_a_secret(self):
        res = self.put(ldap={**LDAP, "bind_password": "pw-made-up"}, oidc={**OIDC, "client_secret": "s3-made-up"})
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.data["ldap"], {**LDAP, "has_password": True})
        self.assertEqual(res.data["oidc"], {**OIDC, "has_secret": True})
        self.assertIn("/api/oidc/callback/", res.data["redirect_uri"])
        seen = str(res.data) + str(list(SettingChange.objects.values()))
        self.assertNotIn("made-up", seen)
        self.assertEqual(get_section("authentication.ldap")["bind_password"], "pw-made-up")
        self.assertEqual(get_section("authentication.oidc")["client_secret"], "s3-made-up")

    def test_saving_back_what_is_shown_changes_nothing(self):
        self.file["authentication"] = {"ldap": {"server_uri": "ldaps://old.example", "bind_dn": "cn=a",
                                                "base_dn": "o=y", "bind_password": "from-the-file"}}
        shown = self.root.get(URL).data
        shown.pop("redirect_uri")
        self.assertTrue(shown["ldap"].pop("has_password"))
        shown["oidc"].pop("has_secret")
        self.assertEqual(self.put(**shown).status_code, 200)
        self.assertFalse(SettingChange.objects.exists())
        self.assertEqual(get_section("authentication.ldap")["bind_password"], "from-the-file")

    def test_a_secret_saved_first_is_not_copied_into_the_database_section(self):
        self.file["authentication"] = {"ldap": {**LDAP, "bind_password": "from-the-file"}}
        self.put(ldap={**LDAP, "base_dn": "o=z"})  # refused without the password
        self.put(ldap={**LDAP, "base_dn": "o=z", "bind_password": "pw-made-up"})
        from settings.models import RuntimeConfig
        row = RuntimeConfig.objects.get(key="authentication.ldap")
        self.assertNotIn("from-the-file", str(row.value) + str(row.page_values))

    def test_the_secret_is_asked_again_when_it_would_go_elsewhere(self):
        self.put(ldap={**LDAP, "bind_password": "pw-made-up"}, oidc={**OIDC, "client_secret": "s3-made-up"})
        changes = [("ldap", {**LDAP, **c}) for c in ({"server_uri": "ldaps://evil.example"}, {"bind_dn": "cn=b"},
                                                     {"verify_ssl": False})]
        changes += [("oidc", {**OIDC, "server_url": "https://evil.example"})]
        for kind, values in changes:
            with self.subTest(values=values):
                for res in (self.put(**{kind: values}),
                            self.root.post(f"{URL}test/{kind}/", {kind: values}, format="json")):
                    self.assertEqual(res.status_code, 400)
                    self.assertIn("again", res.data["error"])

    def test_an_emptied_server_turns_that_sign_in_off_without_a_secret(self):
        self.put(ldap={**LDAP, "bind_password": "pw-made-up"})
        self.assertEqual(self.put(ldap={**LDAP, "server_uri": ""}).status_code, 200)
        self.assertEqual(get_section("authentication.ldap")["server_uri"], "")

    def test_refuses_what_cannot_work(self):
        for body in ({"ldap": {**LDAP, "server_uri": "https://dir.example"}}, {"ldap": {**LDAP, "base_dn": ""}},
                     {"ldap": {**LDAP, "filter": "(uid=x)"}}, {"ldap": {**LDAP, "filter": "(uid=%(user)s"}},
                     {"ldap": {**LDAP, "ca_certificate": "-----BEGIN PRIVATE KEY-----\nx\n"}},
                     {"ldap": {**LDAP, "ca_certificate": "not a certificate"}},
                     {"oidc": {**OIDC, "server_url": "idp.example"}}, {"oidc": {**OIDC, "scopes": "email"}},
                     {"ldap": {"nope": 1}}, {"nope": {}}):
            with self.subTest(body=body):
                self.assertEqual(self.put(**body).status_code, 400)

    def test_a_deploy_keeps_what_the_page_saved(self):
        self.file["authentication"] = {"oidc": {"server_url": "https://file.example", "client_id": "file"}}
        self.put(oidc={**OIDC, "client_secret": "s3-made-up"})
        with mock.patch("settings.management.commands.seed_config.load_file", return_value=copy.deepcopy(self.file)), \
                mock.patch("settings.management.commands.seed_config.load_settings"), \
                mock.patch("settings.management.commands.seed_config.settings_get",
                           lambda key, default=None: _config_common.dotted_get(self.file, key, default)):
            call_command("seed_config", stdout=mock.Mock())
        got = get_section("authentication.oidc")
        self.assertEqual((got["server_url"], got["client_id"], got["client_secret"]),
                         ("https://idp.example", "suspicious", "s3-made-up"))

    def test_an_unreadable_secret_store_is_said_not_crashed(self):
        with mock.patch("settings.sign_in.get_section", side_effect=RuntimeError("could not decrypt")):
            for res in (self.root.get(URL), self.root.post(URL + "test/ldap/", {"ldap": LDAP}, format="json")):
                self.assertEqual(res.status_code, 503)
                self.assertNotIn("decrypt", res.data["error"])

    def test_the_ldap_test_names_the_failing_step(self):
        body = {"ldap": {**LDAP, "bind_password": "pw-made-up"}, "username": "jo*"}
        with mock.patch("settings.sign_in.ldap.initialize") as start:
            conn = start.return_value
            conn.search_s.side_effect = [[("o=x", {})], [("uid=jo,o=x", {})]]
            self.assertEqual(self.root.post(URL + "test/ldap/", body, format="json").data["ok"], True)
            self.assertIn("jo\\2a", conn.search_s.call_args.args[2])  # escaped
            for step, attr, error in (("server", "simple_bind_s", ldap.SERVER_DOWN),
                                      ("bind", "simple_bind_s", ldap.INVALID_CREDENTIALS),
                                      ("search", "search_s", ldap.NO_SUCH_OBJECT)):
                conn.simple_bind_s.side_effect = conn.search_s.side_effect = None
                getattr(conn, attr).side_effect = error("internal detail")
                res = self.root.post(URL + "test/ldap/", body, format="json")
                self.assertEqual((res.data["ok"], res.data["step"]), (False, step))
                self.assertNotIn("internal", res.data["error"])
            conn.simple_bind_s.side_effect = None
            conn.search_s.side_effect = [[("o=x", {})], []]
            self.assertEqual(self.root.post(URL + "test/ldap/", body, format="json").data["step"], "user")

    def test_the_oidc_test_tells_a_refused_secret(self):
        document = {k: "https://idp.example/" + k for k in
                    ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")}
        body = {"oidc": {**OIDC, "client_secret": "s3-made-up"}}

        def get(url, **kwargs):
            return mock.Mock(json=mock.Mock(return_value={"keys": [1]} if url.endswith("jwks_uri") else document))

        for status, error, ok in ((400, "invalid_grant", True), (401, "invalid_client", False), (500, "oops", False),
                                  (404, "nope", False)):
            answer = mock.Mock(status_code=status, json=mock.Mock(return_value={"error": error}))
            with self.subTest(error=error), mock.patch("settings.sign_in.requests.get", get), \
                    mock.patch("settings.sign_in.requests.post", return_value=answer):
                res = self.root.post(URL + "test/oidc/", body, format="json")
                self.assertEqual((res.data["ok"], res.data["step"]), (ok, "" if ok else "secret"))
        with mock.patch("settings.sign_in.requests.get", side_effect=OSError("internal detail")):
            res = self.root.post(URL + "test/oidc/", body, format="json")
            self.assertEqual(res.data["step"], "provider")
