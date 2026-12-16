from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from connectors import engines
from connectors.base import CatalogEntry
from connectors.contrib.attachment_checks import connector as mod
from connectors.contrib.attachment_checks import source
from connectors.contrib.attachment_checks.connector import ATTACHMENT_CHECKS, AttachmentChecksConnector
from connectors.contrib.attachment_checks.tests.test_checks import PDF, PE, mail

ENTRY = CatalogEntry(ATTACHMENT_CHECKS, ATTACHMENT_CHECKS, ("mail_archive",))


def start(msg, value="7"):
    raw = msg.as_bytes() if msg is not None else None
    case = mock.Mock()
    with mock.patch.object(mod.Case.objects, "select_related") as qs, \
            mock.patch.object(mod, "mail_archive_for", return_value=object() if raw is not None else None), \
            mock.patch.object(mod, "read_eml", return_value=raw):
        qs.return_value.filter.return_value.first.return_value = case
        return AttachmentChecksConnector({}).start(ENTRY, "mail_archive", value)


class ConnectorTests(SimpleTestCase):
    def test_manifest_catalog_and_the_role(self):
        m = AttachmentChecksConnector.manifest
        m.validate()
        self.assertEqual((m.name, m.provides, m.enabled_by_default), ("attachment_checks", "analysis", False))
        c = AttachmentChecksConnector({})
        self.assertEqual([e.name for e in c.catalog(data_type="mail_archive")], [ATTACHMENT_CHECKS])
        self.assertEqual(c.catalog(data_type="url"), [])
        self.assertEqual(c.catalog(data_type="mail_archive")[0].weight, 0.1)
        with mock.patch("settings.config.get_section", return_value={"analyzers": {}}):
            self.assertEqual(engines._roles()["attachments"], ATTACHMENT_CHECKS)
        kept = engines.select_analyzers("mail_archive", "7", [ENTRY], {"attachments": ATTACHMENT_CHECKS})
        self.assertEqual([e.name for e in kept], [ATTACHMENT_CHECKS])

    def test_a_disguised_attachment_is_reported_with_its_level_and_notes(self):
        out = start(mail(("invoice.pdf.exe", PE, "application/octet-stream")))
        tax = out.finished.summary["taxonomies"]
        self.assertEqual({t["level"] for t in tax}, {"suspicious"})
        full = out.finished.full["results"][0]
        self.assertTrue(any("double extension" in n for n in full["notes"]))
        self.assertEqual(full["attachments"][0]["real"], "exe")

    def test_the_job_id_fits_the_ledger(self):
        out = start(mail(("invoice.pdf.exe", PE, "application/octet-stream")))
        engines.ledger_ids("attachment_checks", out.job_id, ATTACHMENT_CHECKS)  # ValueError over 50 characters

    def test_a_clean_attachment_gets_no_report(self):
        self.assertIsNone(start(mail(("report.pdf", PDF, "application/pdf"))))

    def test_nothing_to_read_gets_no_report(self):
        self.assertIsNone(start(mail()))            # no attachment
        self.assertIsNone(start(None))              # no stored message
        self.assertIsNone(start(mail(), "not-a-number"))
        self.assertIsNone(AttachmentChecksConnector({}).start(ENTRY, "url", "https://x.test"))

    def test_a_store_outage_is_no_report_not_a_wrong_one(self):
        with mock.patch.object(mod.Case.objects, "select_related") as qs, \
                mock.patch.object(mod, "mail_archive_for", return_value=object()), \
                mock.patch.object(mod, "read_eml", side_effect=OSError("down")):
            qs.return_value.filter.return_value.first.return_value = mock.Mock()
            self.assertIsNone(AttachmentChecksConnector({}).start(ENTRY, "mail_archive", "7"))


class SourceTests(SimpleTestCase):
    def archive(self):
        return SimpleNamespace(mail=SimpleNamespace(mail_id="m-1"), bucket_name="b-1")

    def store(self, names, data=b"RAW"):
        client = mock.Mock()
        client.list.return_value = [SimpleNamespace(name=n) for n in names]
        return client, data

    def test_the_eml_of_the_submission_is_read(self):
        client, data = self.store(["sub/m-1/m-1.headers", "sub/m-1/m-1.eml", "sub/m-1/attachments/x.eml"])
        with mock.patch.object(source, "get_store", return_value=client), \
                mock.patch.object(source, "find_mail_prefix", return_value=("bucket", "sub/m-1/")), \
                mock.patch.object(source, "_read_object_safe", return_value=data) as read:
            self.assertEqual(source.read_eml(self.archive()), b"RAW")
        self.assertEqual(read.call_args.args[2], "sub/m-1/m-1.eml")  # not the one under attachments/

    def test_too_big_missing_or_unlocated_is_none(self):
        client, _ = self.store(["sub/m-1/m-1.eml"])
        with mock.patch.object(source, "get_store", return_value=client), \
                mock.patch.object(source, "find_mail_prefix", return_value=("bucket", "sub/m-1/")), \
                mock.patch.object(source, "_read_object_safe", return_value=b"x" * 11):
            self.assertIsNone(source.read_eml(self.archive(), max_bytes=10))
        client, _ = self.store(["sub/m-1/m-1.txt"])
        with mock.patch.object(source, "get_store", return_value=client), \
                mock.patch.object(source, "find_mail_prefix", return_value=("bucket", "sub/m-1/")):
            self.assertIsNone(source.read_eml(self.archive()))
        with mock.patch.object(source, "get_store", return_value=client), \
                mock.patch.object(source, "find_mail_prefix", return_value=None):
            self.assertIsNone(source.read_eml(self.archive()))
        self.assertIsNone(source.read_eml(SimpleNamespace(mail=SimpleNamespace(mail_id=""), bucket_name="")))
