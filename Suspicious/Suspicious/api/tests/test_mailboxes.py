"""The feeder's mailboxes and options on the Settings page: Admins and superusers only."""
from unittest import mock

from cryptography.fernet import Fernet
from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from settings.feeder import secret_name
from settings.models import Mailbox, SettingChange, StoredSecret
from suspicious import secrets

BASE = "/api/settings/mailboxes/"
OPTIONS = "/api/settings/feeder-options/"
FORM = {"name": "phishing", "host": "imap.corp.example", "port": 993, "encryption": "tls",
        "login": "phishing@corp.example", "password": "s3cret-pass"}


def client_for(name, group=None, **extra):
    user = User.objects.create_user(name, password="x", **extra)
    if group:
        user.groups.add(Group.objects.get_or_create(name=group)[0])
    client = APIClient()
    client.force_authenticate(user)
    return client


class SecretStoreMixin:
    """An in-database secret store, as a one-command install has."""

    def setUp(self):
        cache.clear()
        secrets._CACHE.clear()
        env = mock.patch.dict("os.environ", {"SECRETS_MASTER_KEY": Fernet.generate_key().decode(), "VAULT_ADDR": ""})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(secrets._CACHE.clear)


class MailboxApiTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.admin = client_for("adm", "Admin")

    def test_a_private_key_pasted_as_a_certificate_is_refused_and_kept_nowhere(self):
        pem = "-----BEGIN PRIVATE KEY-----\nmade-up\n-----END PRIVATE KEY-----\n"
        for field in ("ca_cert", "client_cert"):
            res = self.admin.post(BASE, {**FORM, field: pem}, format="json")
            self.assertEqual(res.status_code, 400)
            self.assertIn("client key field", res.data["error"])
        self.assertFalse(Mailbox.objects.exists() or SettingChange.objects.exists())

    def create(self, **over):
        return self.admin.post(BASE, {**FORM, **over}, format="json")

    def test_cert_is_refused_on_every_endpoint_and_superusers_are_not(self):
        pk = self.create().data["id"]
        cert = client_for("cert", "CERT")
        calls = [cert.get(BASE), cert.post(BASE, FORM, format="json"), cert.patch(f"{BASE}{pk}/", {}, format="json"),
                 cert.delete(f"{BASE}{pk}/"), cert.get(OPTIONS), cert.patch(OPTIONS, {}, format="json")]
        self.assertEqual([c.status_code for c in calls], [403] * 6)
        root = client_for("root", is_superuser=True)
        self.assertEqual((root.get(BASE).status_code, root.get(OPTIONS).status_code), (200, 200))
        self.assertIn("manage_feeder", root.get("/api/auth/me/").data["permissions"])
        self.assertNotIn("manage_feeder", cert.get("/api/auth/me/").data["permissions"])

    def test_password_is_stored_as_a_secret_and_never_returned(self):
        made = self.create()
        self.assertEqual(made.status_code, 201)
        listed = self.admin.get(BASE)
        self.assertNotIn("s3cret-pass", made.content.decode() + listed.content.decode())
        self.assertTrue(listed.data["mailboxes"][0]["has_password"])
        self.assertEqual(secrets.get_secret(secret_name(made.data["id"], "password")), "s3cret-pass")
        self.assertEqual(listed.data["mailboxes"][0]["folder"], "INBOX")

    def test_changing_the_server_needs_the_password_again(self):
        pk = self.create().data["id"]
        for change in ({"host": "other.example"}, {"port": 143}, {"encryption": "none"}):
            with self.subTest(change=change):
                self.assertEqual(self.admin.patch(f"{BASE}{pk}/", change, format="json").status_code, 400)
        self.assertEqual(Mailbox.objects.get(pk=pk).host, "imap.corp.example")
        ok = self.admin.patch(f"{BASE}{pk}/", {"host": "other.example", "password": "new-pass"}, format="json")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(secrets.get_secret(secret_name(pk, "password")), "new-pass")

    def test_other_changes_keep_the_stored_password(self):
        pk = self.create().data["id"]
        res = self.admin.patch(f"{BASE}{pk}/", {"enabled": False, "folder": "Reports"}, format="json")
        self.assertEqual((res.status_code, res.data["enabled"], res.data["folder"]), (200, False, "Reports"))
        self.assertEqual(secrets.get_secret(secret_name(pk, "password")), "s3cret-pass")

    def test_deleting_a_mailbox_deletes_its_secrets(self):
        pk = self.create().data["id"]
        self.assertEqual(self.admin.delete(f"{BASE}{pk}/").status_code, 204)
        self.assertFalse(StoredSecret.objects.exists())
        self.assertIsNone(secrets.get_secret(secret_name(pk, "password")) or None)

    def test_without_a_secret_store_saving_answers_503_and_creates_no_row(self):
        with mock.patch.dict("os.environ", {"SECRETS_MASTER_KEY": ""}):
            res = self.create()
        self.assertEqual(res.status_code, 503)
        self.assertFalse(Mailbox.objects.exists())

    def test_bad_values_are_refused(self):
        self.create()
        for bad in ({"name": ""}, {"name": "phishing"}, {"name": "b", "host": ""}, {"name": "b", "host": "a b"},
                    {"name": "b", "login": ""}, {"name": "b", "port": 0}, {"name": "b", "port": 70000},
                    {"name": "b", "password": ""}, {"name": "b", "encryption": "ssl"},
                    {"name": "b", "ca_cert": "not a certificate"}, {"name": "b", "client_cert": "nope"}):
            with self.subTest(bad=bad):
                res = self.create(**bad)
                self.assertEqual(res.status_code, 400, res.data)
                self.assertIsInstance(res.data["error"], str)
        self.assertEqual(Mailbox.objects.count(), 1)

    def test_history_records_the_change_without_the_password(self):
        pk = self.create().data["id"]
        self.admin.patch(f"{BASE}{pk}/", {"password": "new-pass"}, format="json")
        self.admin.delete(f"{BASE}{pk}/")
        rows = SettingChange.objects.filter(key=f"mailbox.{pk}")
        self.assertEqual(rows.count(), 3)
        dumped = str(list(rows.values("old_value", "new_value")))
        self.assertNotIn("s3cret-pass", dumped)
        self.assertNotIn("new-pass", dumped)


class FeederOptionTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.admin = client_for("adm", "Admin")

    def values(self):
        return {o["key"]: o["value"] for o in self.admin.get(OPTIONS).data["options"]}

    def test_defaults_bounds_and_reset(self):
        self.assertEqual(self.values(), {
            "feeder.check_interval_seconds": 10, "feeder.imap_idle": True, "feeder.max_attachment_mb": 25,
            "feeder.max_attachments": 50, "feeder.max_total_mb": 50})
        low = self.admin.patch(OPTIONS, {"feeder.check_interval_seconds": 4}, format="json")
        self.assertEqual(low.status_code, 400)
        cache.clear()
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self.admin.patch(OPTIONS, {"feeder.check_interval_seconds": 30}, format="json")
                             .status_code, 200)
        self.assertEqual(self.values()["feeder.check_interval_seconds"], 30)
        with self.captureOnCommitCallbacks(execute=True):
            self.admin.patch(OPTIONS, {"feeder.check_interval_seconds": None}, format="json")
        self.assertEqual(self.values()["feeder.check_interval_seconds"], 10)

    def test_one_bad_value_saves_nothing_and_unknown_keys_are_refused(self):
        res = self.admin.patch(OPTIONS, {"feeder.imap_idle": False, "feeder.max_attachments": 0}, format="json")
        self.assertEqual(res.status_code, 400)
        self.assertTrue(self.values()["feeder.imap_idle"])
        self.assertEqual(self.admin.patch(OPTIONS, {"feeder.nope": 1}, format="json").status_code, 400)
