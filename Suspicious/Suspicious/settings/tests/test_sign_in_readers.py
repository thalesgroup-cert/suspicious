"""The sign-in secrets: new place first, old place still read, and only for the server they were typed for."""
from unittest import mock

from django.test import TestCase

from api.tests.test_mailboxes import SecretStoreMixin
from settings.config import SCOPE_SECTIONS, get_scope_config, get_section
from settings.models import RuntimeConfig
from suspicious import _config_common
from suspicious.secrets import _write_to_db

CASES = (("authentication.ldap", "server_uri", "password_server", "bind_password", "integrations.ldap.bind_password"),
         ("authentication.oidc", "server_url", "secret_server", "client_secret", "integrations.oidc.client_secret"))


class SignInSecretTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.file = _config_common.load_shipped_defaults()
        patcher = mock.patch("suspicious._config_common.load_settings", lambda: self.file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_secret_follows_its_server_and_no_other(self):
        for section, server, bound, field, new_path in CASES:
            with self.subTest(section=section):
                _write_to_db(f"{section}.{field}", "from-ops")
                _write_to_db(new_path, "typed")
                row = RuntimeConfig.objects.create(scope="backend", key=section,
                                                   value={server: "a.example", bound: "a.example", "bind_dn": "cn=a"})
                got = get_section(section)
                self.assertEqual(got[field], "typed")
                self.assertNotIn(bound, got)
                row.value = {server: "b.example", bound: "a.example", "bind_dn": "cn=a"}
                row.save()
                from django.core.cache import cache
                cache.clear()
                self.assertEqual(get_section(section)[field], "from-ops")

    def test_no_other_secret_stands_in_for_the_one_typed_for_a_server(self):
        for section, server, bound, field, new_path in CASES:
            self.file["authentication"] = {section.split(".")[1]: {server: "a.example", field: "FILE-SECRET"}}
            RuntimeConfig.objects.create(scope="backend", key=section,
                                         value={server: "b.example", bound: "b.example", "bind_dn": "cn=a"})
            from django.core.cache import cache
            cache.clear()
            with self.subTest(section=section, case="the typed one is gone"):
                self.assertEqual(get_section(section)[field], "")
            with self.subTest(section=section, case="settings.json preferred"), \
                    mock.patch.dict("os.environ", {"SECRETS_PREFER_SETTINGS": "1"}):
                _write_to_db(new_path, "typed")
                self.assertEqual(get_section(section)[field], "typed")

    def test_an_anonymous_bind_sends_no_password(self):
        self.file["authentication"] = {"ldap": {"server_uri": "ldaps://a.example", "bind_password": "FILE-SECRET"}}
        for value in ({"server_uri": "ldaps://evil.example", "bind_dn": ""}, {"server_uri": "ldaps://a.example"}):
            RuntimeConfig.objects.update_or_create(scope="backend", key="authentication.ldap", defaults={"value": value})
            from django.core.cache import cache
            cache.clear()
            with self.subTest(value=value):
                self.assertEqual(get_section("authentication.ldap")["bind_password"], "")

    def test_the_config_scope_hands_out_no_sign_in_secret(self):
        _write_to_db("integrations.ldap.bind_password", "typed")
        _write_to_db("integrations.oidc.client_secret", "typed")
        self.assertNotIn("typed", str(get_scope_config("backend")["authentication"]))

    def test_django_admin_keeps_sign_in_for_superusers(self):
        from django.contrib.admin.sites import site
        from django.contrib.auth.models import User
        from django.test import RequestFactory

        row = RuntimeConfig.objects.create(scope="backend", key="authentication.oidc", value={})
        model_admin = site._registry[RuntimeConfig]
        request = RequestFactory().get("/")
        for superuser in (False, True):
            request.user = User(is_superuser=superuser, is_staff=True, is_active=True)
            with self.subTest(superuser=superuser):
                self.assertEqual(row in model_admin.get_queryset(request), superuser)
                form = model_admin.get_form(request)(data={"scope": "backend", "key": "authentication.ldap",
                                                           "value": '{"server_url": ""}', "page_values": "{}"})
                self.assertEqual(form.is_valid(), superuser, form.errors)

    def test_a_deploy_reseeds_both_sections(self):
        self.assertLessEqual({"authentication.ldap", "authentication.oidc"}, set(SCOPE_SECTIONS["backend"]))
