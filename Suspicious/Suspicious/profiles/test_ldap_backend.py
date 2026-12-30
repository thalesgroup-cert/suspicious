"""LDAP sign-in reads its settings when someone signs in, not when the process starts."""
from unittest import mock

import ldap
from django.conf import settings
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from django.test import TestCase

from profiles import ldap_backend
from profiles.profiles_utils.ldap import Ldap, connection_options

CFG = {"server_uri": "ldaps://dir.example", "base_dn": "o=x", "bind_dn": "cn=robot", "bind_password": "pw-made-up"}


class ConfiguredLdapBackendTests(TestCase):
    def run_backend(self, cfg):
        backend = ldap_backend.ConfiguredLDAPBackend()
        with mock.patch.object(ldap_backend, "get_section", return_value=cfg), \
                mock.patch.object(ldap_backend, "plain_section", return_value=cfg), \
                mock.patch("django_auth_ldap.backend.LDAPBackend.authenticate", return_value="signed-in") as parent:
            return backend, backend.authenticate(None, username="jo", password="x"), parent

    def test_nothing_configured_leaves_the_directory_alone(self):
        for cfg in ({}, {"server_uri": ""}, {"server_uri": "ldaps://dir.example"}):
            with self.subTest(cfg=cfg):
                _, result, parent = self.run_backend(cfg)
                self.assertIsNone(result)
                parent.assert_not_called()

    def test_the_settings_of_the_moment_are_used(self):
        backend, result, _ = self.run_backend(CFG)
        self.assertEqual(result, "signed-in")
        self.assertEqual((backend.settings.SERVER_URI, backend.settings.BIND_DN, backend.settings.BIND_PASSWORD,
                          backend.settings.CACHE_TIMEOUT), ("ldaps://dir.example", "cn=robot", "pw-made-up", 0))
        self.assertEqual(backend.settings.USER_SEARCH.filterstr, "(uid=%(user)s)")

    def test_a_local_account_signs_in_when_the_settings_cannot_be_read(self):
        User.objects.create_user("local", password="pw-made-up-1")
        with mock.patch.object(ldap_backend, "plain_section", side_effect=RuntimeError("store down")):
            self.assertEqual(authenticate(username="local", password="pw-made-up-1").username, "local")
        self.assertIn("profiles.ldap_backend.ConfiguredLDAPBackend", settings.AUTHENTICATION_BACKENDS)

    def test_no_secret_is_read_while_nothing_is_configured(self):
        with mock.patch.object(ldap_backend, "plain_section", return_value={}), \
                mock.patch.object(ldap_backend, "get_section") as secrets_read:
            self.assertIsNone(ldap_backend.ConfiguredLDAPBackend().authenticate(None, username="jo", password="x"))
        secrets_read.assert_not_called()

    def test_without_a_server_nothing_is_contacted(self):
        with mock.patch.object(Ldap, "initialize_ldap") as connect, \
                mock.patch("profiles.profiles_utils.ldap._ldap_config", return_value={"server_uri": ""}):
            Ldap.create_user(User.objects.create_user("jo"))
        connect.assert_not_called()
        with mock.patch("profiles.profiles_utils.ldap._ldap_config", return_value={"server_uri": ""}), \
                mock.patch("profiles.profiles_utils.ldap.ldap.initialize") as start, \
                self.assertRaises(ldap.LDAPError):
            Ldap().initialize_ldap()
        start.assert_not_called()

    def test_the_certificate_is_checked_unless_switched_off_and_a_ca_can_be_given(self):
        self.assertEqual(connection_options({})[ldap.OPT_X_TLS_REQUIRE_CERT], ldap.OPT_X_TLS_DEMAND)
        self.assertEqual(connection_options({"verify_ssl": False})[ldap.OPT_X_TLS_REQUIRE_CERT], ldap.OPT_X_TLS_NEVER)
        options = connection_options({"ca_certificate": "made-up pem"})
        with open(options[ldap.OPT_X_TLS_CACERTFILE]) as handle:
            self.assertEqual(handle.read(), "made-up pem")
        self.assertEqual(list(options)[-1], ldap.OPT_X_TLS_NEWCTX)  # applies what was set before it
