"""`import_feeder_config`: an existing feeder config.json is taken over once."""
import datetime
import io
import json
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from django.core.management import call_command
from django.test import TestCase

from api.tests.test_mailboxes import SecretStoreMixin
from settings.config import get_section
from settings.feeder import feeder_option, secret_name
from settings.models import Mailbox, RuntimeConfig, SettingChange
from suspicious._config_common import load_shipped_defaults
from suspicious.secrets import get_secret

# the entries of email-feeder/config-sample.json
SAMPLE = {"mail-connectors": {
    "imap": {"imap-dev": {"enable": True, "host": "localhost", "port": 3143, "login": "imap_user",
                          "password": "imap_password", "mailbox_to_monitor": "INBOX"}},
    "imaps": {"imaps-dev": {"enable": False, "host": "localhost", "port": 3993, "login": "imap_user",
                            "password": "imap_password", "rootcafile": "/path/to/dev/rootcafile.pem"}}},
    "timer-inbox-emails": 10, "imap-idle": True}

CONFIG = {
    "mail-connectors": {
        "imap": {"plain-box": {"enable": False, "host": "mail.corp.example", "port": 143,
                               "login": "a@corp.example", "password": "pw-plain-123"}},
        "imaps": {"phishing": {"enable": True, "host": "imap.corp.example", "port": 993,
                               "login": "phishing@corp.example", "password": "pw-tls-456",
                               "mailbox_to_monitor": "Reports", "rootcafile": "/certs/root.pem"}},
    },
    "timer-inbox-emails": 90,
    "imap-idle": False,
    "caps": {"max_attachment_bytes": 10 * 1024 * 1024, "max_attachments": 9999},
    "mail": {"server": "smtp.corp.example", "port": 587, "username": "robot", "password": "pw-smtp-789",
             "tls": True, "group": "Blue Team", "company_name": "corp.example",
             "security_msg": "soc@corp.example", "socials": {"linkedin": "https://social.example/corp"}},
}


def _certificate() -> str:
    """A throwaway self-signed certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class ImportFeederConfigTests(SecretStoreMixin, TestCase):
    def setUp(self):
        super().setUp()
        # a fresh install: the shipped defaults, no settings.json
        patcher = mock.patch("suspicious._config_common.load_settings", return_value=load_shipped_defaults())
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_import(self, config):
        out = io.StringIO()
        text = config if isinstance(config, str) else json.dumps(config)
        with mock.patch("sys.stdin", io.StringIO(text)):
            call_command("import_feeder_config", stdout=out, stderr=out)
        return out.getvalue()

    def test_takes_mailboxes_options_and_mail_settings(self):
        out = self.run_import(CONFIG)
        box = Mailbox.objects.get(name="phishing")
        self.assertEqual((box.host, box.port, box.encryption, box.folder, box.enabled),
                         ("imap.corp.example", 993, "tls", "Reports", True))
        self.assertEqual(get_secret(secret_name(box.pk, "password")), "pw-tls-456")
        plain = Mailbox.objects.get(name="plain-box")
        self.assertEqual((plain.encryption, plain.folder, plain.enabled), ("none", "INBOX", False))
        self.assertEqual(feeder_option("feeder.check_interval_seconds"), 90)
        self.assertIs(feeder_option("feeder.imap_idle"), False)
        self.assertEqual(feeder_option("feeder.max_attachment_mb"), 10)
        self.assertEqual(feeder_option("feeder.max_attachments"), 500)  # clamped
        smtp = get_section("email.smtp")
        self.assertEqual((smtp["server"], smtp["port"], smtp["username"], smtp["password"]),
                         ("smtp.corp.example", 587, "robot", "pw-smtp-789"))
        self.assertEqual(get_section("email.content")["team_name"], "Blue Team")  # over the shipped default
        self.assertEqual(get_section("email.links")["security_text"], "soc@corp.example")
        self.assertEqual(get_section("email.socials")["linkedin"], "https://social.example/corp")
        self.assertIn("phishing", out)
        self.assertIn("upload", out.lower())
        for secret in ("pw-plain-123", "pw-tls-456", "pw-smtp-789", "corp.example"):
            self.assertNotIn(secret, out)

    def test_takes_the_certificates_the_feeder_added(self):
        ca = _certificate()
        box = {"enable": True, "host": "imap.corp.example", "port": 993, "login": "u@corp.example",
               "password": "pw-tls-456", "rootcafile": "/certs/root.pem", "rootca_pem": ca,
               "certfile": "/certs/cert.pem", "client_cert_pem": ca, "client_key_pem": "made-up-key"}
        out = self.run_import({"mail-connectors": {"imaps": {"private-ca": box}}})
        saved = Mailbox.objects.get(name="private-ca")
        self.assertEqual((saved.ca_cert, saved.client_cert), (ca.strip(), ca.strip()))
        self.assertEqual(get_secret(secret_name(saved.pk, "client_key")), "made-up-key")
        self.assertNotIn("upload", out.lower())
        self.assertNotIn("made-up-key", out)

    def test_a_certificate_that_is_refused_does_not_lose_the_mailbox(self):
        box = {"enable": True, "host": "imap.corp.example", "port": 993, "login": "u@corp.example",
               "password": "pw-tls-456", "rootcafile": "/certs/root.pem", "rootca_pem": "not a certificate"}
        out = self.run_import({"mail-connectors": {"imaps": {"private-ca": box}}})
        self.assertEqual(Mailbox.objects.get(name="private-ca").ca_cert, "")
        self.assertIn("upload", out.lower())

    def test_a_deploy_seed_keeps_the_imported_mail_settings(self):
        self.run_import(CONFIG)
        row = RuntimeConfig.objects.get(key="email.smtp")
        self.assertEqual(row.page_values.get("server"), "smtp.corp.example")

    def test_runs_once(self):
        self.run_import(CONFIG)
        Mailbox.objects.all().delete()
        self.run_import(CONFIG)
        self.assertFalse(Mailbox.objects.exists())

    def test_keeps_what_is_already_there(self):
        Mailbox.objects.create(name="phishing", host="kept.corp.example", port=993, login="x")
        RuntimeConfig.objects.create(scope="shared", key="email.smtp", value={"server": "kept.smtp.example"})
        RuntimeConfig.objects.create(scope="feeder", key="feeder.check_interval_seconds", value=30)
        self.run_import(CONFIG)
        self.assertEqual(Mailbox.objects.get(name="phishing").host, "kept.corp.example")
        self.assertEqual(get_section("email.smtp")["server"], "kept.smtp.example")
        # another server's account must not be sent to the one in use
        smtp = get_section("email.smtp")
        self.assertFalse(smtp.get("username") or smtp.get("password"))
        self.assertEqual(feeder_option("feeder.check_interval_seconds"), 30)

    def test_the_shipped_sample_imports_nothing(self):
        self.run_import(SAMPLE)
        self.assertFalse(Mailbox.objects.exists())
        self.assertFalse(RuntimeConfig.objects.exists())

    def test_without_a_secret_store_nothing_is_imported_or_marked(self):
        with mock.patch.dict("os.environ", {"SECRETS_MASTER_KEY": ""}):
            out = self.run_import(CONFIG)
        self.assertIn("SECRETS_MASTER_KEY", out)
        self.assertFalse(Mailbox.objects.exists())
        self.assertFalse(SettingChange.objects.filter(key="feeder-import").exists())

    def test_empty_or_broken_input_warns_and_marks_nothing(self):
        self.assertIn("JSON", self.run_import("{not json"))
        self.run_import("")
        self.assertFalse(SettingChange.objects.exists())
