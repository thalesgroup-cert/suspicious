"""What the feeder is given: its mailboxes with their secrets, and its options."""
from unittest import mock

from django.contrib.auth.models import Group, User
from django.core.management import call_command
from django.test import TestCase
from rest_framework.test import APIClient

from api.tests.test_mailboxes import BASE, FORM, SecretStoreMixin, client_for
from settings.models import SettingChange

URL = "/api/config/feeder/"
TOKEN = "a1b2c3d4" * 6


def with_token(token):
    client = APIClient(raise_request_exception=False)
    client.credentials(HTTP_AUTHORIZATION=f"Token {token}")
    return client


class FeederConfigTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.admin = client_for("adm", "Admin")
        self.admin.post(BASE, FORM, format="json")
        self.admin.post(BASE, {**FORM, "name": "plain", "encryption": "none", "port": 143, "enabled": False},
                        format="json")

    def register(self, token=TOKEN):
        with mock.patch.dict("os.environ", {"FEEDER_API_TOKEN": token}):
            call_command("register_feeder_token", stdout=mock.Mock(), stderr=mock.Mock())

    def test_the_registered_token_reads_the_mailboxes(self):
        self.register()
        res = with_token(TOKEN).get(URL)
        self.assertEqual(res.status_code, 200)
        box = res.data["mail-connectors"]["imaps"]["phishing"]
        self.assertEqual((box["host"], box["port"], box["password"], box["mailbox_to_monitor"], box["enable"]),
                         ("imap.corp.example", 993, "s3cret-pass", "INBOX", True))
        self.assertEqual((box["rootca_pem"], box["client_cert_pem"], box["client_key_pem"]), (None, None, None))
        self.assertFalse(res.data["mail-connectors"]["imap"]["plain"]["enable"])
        self.assertEqual((res.data["timer-inbox-emails"], res.data["imap-idle"]), (10, True))
        self.assertEqual(res.data["caps"], {"max_attachment_bytes": 25 * 1048576, "max_attachments": 50,
                                            "max_total_bytes": 50 * 1048576})

    def test_a_password_changed_by_another_process_is_not_answered_from_the_cache(self):
        from settings.feeder import secret_name
        from settings.models import Mailbox
        from suspicious import secrets

        self.register()
        name = secret_name(Mailbox.objects.get(name="phishing").pk, "password")
        with_token(TOKEN).get(URL)
        secrets._write_to_db(name, "changed-elsewhere")  # what another worker's save leaves here
        res = with_token(TOKEN).get(URL)
        self.assertEqual(res.data["mail-connectors"]["imaps"]["phishing"]["password"], "changed-elsewhere")

    def test_a_new_token_revokes_the_earlier_ones(self):
        self.register()
        self.register("f9e8d7c6" * 6)
        self.assertEqual(with_token(TOKEN).get(URL).status_code, 401)
        self.assertEqual(with_token("f9e8d7c6" * 6).get(URL).status_code, 200)

    def test_only_the_feeder_group_is_given_mailboxes(self):
        self.assertEqual(client_for("cert", "CERT").get(URL).status_code, 403)
        self.assertEqual(self.admin.get(URL).status_code, 403)
        root = client_for("root", is_superuser=True).get(URL)
        self.assertEqual(root.status_code, 200)
        self.assertNotIn("mail-connectors", root.data)

    def test_an_unreadable_secret_store_is_an_error_not_an_empty_list(self):
        self.register()
        with mock.patch("settings.feeder.get_secret", side_effect=RuntimeError("down")):
            self.assertEqual(with_token(TOKEN).get(URL).status_code, 503)

    def test_registering_is_idempotent_and_refuses_a_short_value(self):
        from knox.models import AuthToken

        self.register()
        self.register()
        self.assertEqual(AuthToken.objects.filter(user__username="svc-feeder").count(), 1)
        self.register("")
        self.register("short")
        self.assertEqual(AuthToken.objects.count(), 1)
        self.assertEqual(with_token("short").get(URL).status_code, 401)
        self.assertEqual(list(User.objects.get(username="svc-feeder").groups.all()), [Group.objects.get(name="feeder")])


class UntouchedFeederConfigTests(SecretStoreMixin, TestCase):
    """Until someone configures mailboxes here, a feeder keeps the ones in its own config.json."""

    def answer(self):
        client = APIClient()
        client.force_authenticate(User.objects.get_or_create(username="svc-feeder")[0])
        User.objects.get(username="svc-feeder").groups.add(Group.objects.get_or_create(name="feeder")[0])
        return client.get(URL).data

    def test_nothing_configured_says_nothing_about_mailboxes(self):
        data = self.answer()
        for key in ("mail-connectors", "timer-inbox-emails", "imap-idle", "caps"):
            self.assertNotIn(key, data)

    def test_the_last_deleted_mailbox_leaves_an_empty_list(self):
        admin = client_for("adm", "Admin")
        box = admin.post(BASE, FORM, format="json").data
        admin.delete(f"{BASE}{box['id']}/")
        self.assertEqual(self.answer()["mail-connectors"], {"imap": {}, "imaps": {}})

    def test_an_import_counts_as_configured(self):
        SettingChange.objects.create(key="feeder-import")
        self.assertEqual(self.answer()["mail-connectors"], {"imap": {}, "imaps": {}})
