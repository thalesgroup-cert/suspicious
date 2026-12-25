from io import StringIO
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from domain_process.models import Domain
from ioc_extract import store
from ioc_extract.models import Indicator, Sighting
from mail_feeder.models import Mail
from mail_feeder.utils.email_observables.services import EmailObservablesService
from settings.models import AllowListDomain

E_ = "evil-bank.com"
RAW = (f"From: x@sender-bad.com\nSubject: s\nMessage-ID: <a@b.net>\nContent-Type: text/plain\n\n"
       f"https://{E_}/a and https://intranet.corp.com/b and https://listed.org/c CVE-2026-12345\n").encode()


def new_mail(n=1):
    return Mail.objects.create(subject="s", reportedBy="r", date=timezone.now(), to="t", mail_id=f"ioc-{n}")


def config(value):
    return patch("ioc_extract.store.get_config", return_value=value)


@patch("ioc_extract.store._own_domains", return_value=["corp.com"])
class StoreTests(TestCase):
    def setUp(self):
        AllowListDomain.objects.create(domain=Domain.objects.create(value="listed.org"))

    def test_the_new_extractor_is_off_by_default(self, _):
        self.assertFalse(store.enabled())
        with config("new"):
            self.assertTrue(store.enabled())
        with config("nonsense"):
            self.assertFalse(store.enabled())

    def test_what_is_analyzed_and_what_is_only_recorded(self, _):
        sent = {(kind, value) for kind, value, _places in store.artifacts(store.run(RAW))}
        self.assertLessEqual({("url", f"https://{E_}/a"), ("domain", E_), ("domain", "sender-bad.com"),
                              ("mail", "x@sender-bad.com"), ("url", "https://listed.org/c")}, sent)
        self.assertNotIn(("url", "https://intranet.corp.com/b"), sent)  # own domain
        self.assertFalse([v for k, v in sent if "CVE" in v or "@b.net" in v])
        reasons = {(f.kind, f.value): f.reason for f in store.run(RAW).findings}
        self.assertEqual(reasons["url", "https://listed.org/c"], "allow-listed")

    def test_a_company_sender_is_not_sent_on(self, _):
        from settings.models import WatcherLegitDomain
        WatcherLegitDomain.objects.create(domain=Domain.objects.create(value="partner.com"))
        raw = b"From: ceo@partner.com\nContent-Type: text/plain\n\nwrite help@partner.com\n"
        sent = {value for kind, value, _places in store.artifacts(store.run(raw)) if kind == "mail"}
        self.assertEqual(sent, {"help@partner.com"})  # a body address as before, never the claimed sender

    def test_sightings_are_replaced_and_indicators_shared(self, _):
        mail, other = new_mail(1), new_mail(2)
        findings = store.run(RAW).findings
        store.save(mail, findings)
        count = Sighting.objects.filter(mail=mail).count()
        self.assertEqual(count, len(findings))
        store.save(mail, findings)
        self.assertEqual(Sighting.objects.filter(mail=mail).count(), count)
        indicators = Indicator.objects.count()
        store.save(other, findings)
        self.assertEqual(Indicator.objects.count(), indicators)
        sighting = Sighting.objects.get(mail=mail, indicator__kind="cve")
        self.assertEqual((sighting.decision, sighting.place), ("record", "text"))

    def test_qr_sightings_and_the_mail_text_do_not_erase_each_other(self, _):
        mail = new_mail()
        store.save_qr(mail, ["https://qr-bad.com/x"])
        store.save(mail, store.run(RAW).findings)
        self.assertTrue(Sighting.objects.filter(mail=mail, place="qr").exists())
        store.save_qr(mail, ["https://qr-bad.com/x"])
        self.assertEqual(Sighting.objects.filter(mail=mail, place="qr", indicator__kind="url").count(), 1)

    def test_deleting_the_mail_leaves_orphans_for_the_nightly_cleanup(self, _):
        from tasp.tasks import delete_old_reports
        mail = new_mail()
        store.save(mail, store.run(RAW).findings)
        mail.delete()
        self.assertFalse(Sighting.objects.exists())
        self.assertTrue(Indicator.objects.exists())
        delete_old_reports.apply()
        self.assertFalse(Indicator.objects.exists())

    def test_the_mail_pipeline_uses_the_setting(self, _):
        import json
        import tempfile
        from pathlib import Path

        old = json.dumps({"urls": {"0": "https://old-only.com/z"}})
        with tempfile.TemporaryDirectory() as workdir:
            Path(workdir, "m.eml").write_bytes(RAW)
            for value, expected, absent in (("old", "https://old-only.com/z", f"https://{E_}/a"),
                                            ("new", f"https://{E_}/a", "https://old-only.com/z")):
                with self.subTest(value), config(value), patch(
                        "mail_feeder.utils.email_observables.services.email_analysis", return_value=old):
                    mail = new_mail(value)
                    with patch("mail_feeder.utils.email_observables.services.ArtifactService") as artifacts, patch(
                            "mail_feeder.utils.email_observables.services.AttachmentService"):
                        EmailObservablesService().handle_rich_observables("m", mail, {}, workdir)
                    data = {a.data for a in artifacts.return_value.handle_artifacts.call_args.args[0]}
                    self.assertIn(expected, data)
                    self.assertNotIn(absent, data)
                    self.assertEqual(Sighting.objects.filter(mail=mail).exists(), value == "new")

    def test_a_failing_new_extractor_falls_back_to_the_old_one(self, _):
        artifacts = []
        with config("new"), patch("ioc_extract.store.run", side_effect=RuntimeError):
            result = EmailObservablesService()._new_observables(__file__, artifacts)
        self.assertIsNone(result)
        self.assertEqual(artifacts, [])

    def test_compare_prints_counts_and_no_values_unless_asked(self, _):
        with patch("ioc_extract.management.commands.ioc_compare.stored_mails", return_value=[RAW]), patch(
                "ioc_extract.management.commands.ioc_compare.analyzers_per_type", return_value={"url": 3}):
            out = StringIO()
            call_command("ioc_compare", stdout=out)
            self.assertIn("1 mail", out.getvalue())
            self.assertIn("url", out.getvalue())
            self.assertNotIn("sender-bad.com", out.getvalue())
            out = StringIO()
            call_command("ioc_compare", "--values", stdout=out)
            self.assertIn("+ mail x@sender-bad.com", out.getvalue())
        self.assertFalse(Sighting.objects.exists())

    def test_the_migration_matches_the_models(self, _):
        call_command("makemigrations", "ioc_extract", "--check", "--dry-run", stdout=StringIO())
