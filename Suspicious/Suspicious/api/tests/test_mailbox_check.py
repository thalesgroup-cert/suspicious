"""The Test button: log in and open the folder, read nothing, change nothing."""
import imaplib
import ssl
from unittest import mock

from django.test import SimpleTestCase, TestCase

from api.tests.test_mailboxes import BASE, FORM, SecretStoreMixin, client_for
from settings.mailbox_check import check_mailbox

TEST = BASE + "test/"
ARGS = dict(host="imap.corp.example", port=993, encryption="tls", login="u@corp.example",
            password="s3cret-pass", folder="INBOX")


def server(**over):
    imap = mock.Mock()
    imap.select.return_value = ("OK", [b"1"])
    for name, value in over.items():
        getattr(imap, name).configure_mock(**value)
    return imap


class CheckMailboxTests(SimpleTestCase):
    def check(self, imap=None, connect_error=None, **over):
        with mock.patch("settings.mailbox_check.imaplib.IMAP4_SSL",
                        side_effect=connect_error, return_value=imap) as made:
            return check_mailbox(**{**ARGS, **over}), made

    def test_success_opens_the_folder_read_only_and_reads_no_mail(self):
        imap = server()
        result, made = self.check(imap)
        self.assertEqual(result, {"ok": True, "step": "", "error": ""})
        imap.select.assert_called_once_with('"INBOX"', readonly=True)
        self.assertEqual({c[0] for c in imap.method_calls}, {"login", "select", "logout"})
        self.assertEqual(made.call_args.kwargs["timeout"], 10)

    def test_each_failing_step_names_itself_and_leaks_nothing(self):
        bad = imaplib.IMAP4.error("LOGIN failed for s3cret-pass")
        cases = {"connect": dict(connect_error=OSError("s3cret-pass")),
                 "login": dict(imap=server(login={"side_effect": bad})),
                 "folder": dict(imap=server(select={"return_value": ("NO", [b"no s3cret-pass"])}))}
        for step, kwargs in cases.items():
            with self.subTest(step=step):
                result, _ = self.check(**kwargs)
                self.assertEqual((result["ok"], result["step"]), (False, step))
                self.assertNotIn("s3cret-pass", result["error"])

    def test_a_certificate_error_says_so(self):
        result, _ = self.check(connect_error=ssl.SSLCertVerificationError("x"))
        self.assertEqual(result["step"], "connect")
        self.assertIn("certificate", result["error"])

    def test_without_encryption_a_plain_connection_is_used(self):
        with mock.patch("settings.mailbox_check.imaplib.IMAP4", return_value=server()) as plain:
            self.assertTrue(check_mailbox(**{**ARGS, "encryption": "none", "port": 143})["ok"])
        plain.assert_called_once()


class CheckMailboxApiTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.admin = client_for("adm", "Admin")
        patcher = mock.patch("api.views.mailboxes.check_mailbox", return_value={"ok": True, "step": "", "error": ""})
        self.check = patcher.start()
        self.addCleanup(patcher.stop)

    def test_form_values_are_tested_and_nothing_is_saved(self):
        self.assertEqual(self.admin.post(TEST, FORM, format="json").data["ok"], True)
        self.assertEqual(self.check.call_args.kwargs["password"], "s3cret-pass")
        self.assertEqual(self.admin.get(BASE).data["mailboxes"], [])

    def test_a_saved_mailbox_uses_its_password_only_on_the_same_server(self):
        pk = self.admin.post(BASE, FORM, format="json").data["id"]
        self.assertEqual(self.admin.post(TEST, {"id": pk}, format="json").status_code, 200)
        self.assertEqual(self.check.call_args.kwargs["password"], "s3cret-pass")
        self.check.reset_mock()
        res = self.admin.post(TEST, {"id": pk, "host": "evil.example"}, format="json")
        self.assertEqual(res.status_code, 400)
        self.check.assert_not_called()

    def test_cert_is_refused(self):
        self.assertEqual(client_for("cert", "CERT").post(TEST, FORM, format="json").status_code, 403)
