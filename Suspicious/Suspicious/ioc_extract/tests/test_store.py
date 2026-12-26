import os
import tempfile
from datetime import timedelta
from io import StringIO
from unittest.mock import patch

from django.core.management import call_command
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from domain_process.models import Domain
from ioc_extract import store
from ioc_extract.models import Indicator, Review, Sighting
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

    def test_a_company_address_is_never_sent_on(self, _):
        from settings.models import WatcherLegitDomain
        WatcherLegitDomain.objects.create(domain=Domain.objects.create(value="partner.com"))
        raw = (b"From: ceo@partner.com\nSubject: sub@partner.com\nContent-Type: text/plain\n\n"
               b"write help@partner.com or x[at]partner[.]com\n")
        self.assertFalse([v for k, v, _p in store.artifacts(store.run(raw)) if k == "mail"])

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
        self.assertTrue(Indicator.objects.exists())  # just seen: a worker may be linking it
        Indicator.objects.update(last_seen=timezone.now() - timedelta(days=2))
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


class Body:
    @staticmethod
    def raw(text):
        return f"Content-Type: text/plain; charset=utf-8\n\n{text}\n".encode()


@patch("ioc_extract.store._own_domains", return_value=["corp.com"])
class ReviewTests(TestCase):
    def test_the_allow_lists_are_read_once_per_mail(self, _):
        raw = Body.raw(" ".join(f"https://n{n}.example.com/ https://evil-bank.com/a" for n in range(200)))
        with CaptureQueriesContext(connection) as queries:
            store.run(raw)
        self.assertLessEqual(len(queries), 10)

    def test_allow_listed_means_what_analysis_means_by_it(self, _):
        from settings.models import DenyListDomain
        AllowListDomain.objects.create(domain=Domain.objects.create(value="listed.org"))
        wide = Domain.objects.create(value="wide.org")
        AllowListDomain.objects.create(domain=wide, include_subdomains=True)
        DenyListDomain.objects.create(domain=Domain.objects.create(value="corp.com"))
        reasons = {(f.kind, f.value): f.reason for f in store.run(Body.raw(
            "https://www.listed.org/a https://tenant.listed.org/b https://x.wide.org/c https://corp.com/d")).findings}
        self.assertEqual(reasons["url", "https://www.listed.org/a"], "allow-listed")
        self.assertEqual(reasons["url", "https://tenant.listed.org/b"], "")
        self.assertEqual(reasons["url", "https://x.wide.org/c"], "allow-listed")
        self.assertEqual(reasons["url", "https://corp.com/d"], "")  # a deny-listed own domain is analyzed

    def test_a_character_no_database_takes_is_replaced(self, _):
        raw = b"Content-Type: text/plain; charset=utf-7\n\nhttps://evil-bank.com/+2AA- and +AAA-\n"
        mail = new_mail()
        store.save(mail, store.run(raw).findings)
        self.assertTrue(Sighting.objects.filter(mail=mail).exists())
        for finding in store.run(raw).findings:
            (finding.value + finding.raw).encode("utf-8")
            self.assertNotIn("\x00", finding.value + finding.raw)

    def test_a_qr_text_that_is_not_sent_on_is_recorded(self, _):
        mail = new_mail()
        store.save_qr(mail, ["www.qr-bad.com", "https://qr-two.com/x"])
        decisions = {s.indicator.value: s.decision for s in Sighting.objects.filter(mail=mail)}
        self.assertEqual((decisions["qr-bad.com"], decisions["https://qr-two.com/x"]), ("record", "analyze"))

    def test_a_cut_reading_keeps_the_old_values_too(self, _):
        import json
        import tempfile
        from pathlib import Path

        token = "9e107d9d372bb6826bd81d3542a419d6"
        old = json.dumps({"urls": {"0": "https://old-only.com/z"}, "body_hash": [token]})
        with tempfile.TemporaryDirectory() as workdir:
            Path(workdir, "m.eml").write_bytes(Body.raw(f"a.com/{token} " + "x " * 100 + "https://evil-bank.com/a"))
            with config("new"), patch("ioc_extract.extract.MAX_CHARS", 60), patch(
                    "mail_feeder.utils.email_observables.services.email_analysis", return_value=old):
                result = EmailObservablesService().extract_observables("m", {}, workdir)
        self.assertIn("https://old-only.com/z", {a.data for a in result.artifacts})
        self.assertNotIn(token, {a.data for a in result.artifacts})

    def test_a_link_to_an_address_reaches_the_case_only_when_the_extractor_is_on(self, _):
        from url_process.url_utils.url_handler import URLHandler
        for value, kept in (("old", False), ("new", True)):
            for url in (f"http://45.77.12.9/{value}", f"http://760024073/{value}"):
                with self.subTest(url), config(value):
                    self.assertEqual(URLHandler().handle_url(url)[0] is not None, kept)
        with config("new"):
            self.assertIsNone(URLHandler().handle_url("http://10.0.0.1/x")[0])

    def test_compare_counts_only_what_is_analyzed_and_prints_safely(self, _):
        from settings.models import WatcherLegitDomain
        WatcherLegitDomain.objects.create(domain=Domain.objects.create(value="partner.com"))
        raw = Body.raw("10.0.0.1 999.1.1.1 bob@partner.com https://evil.com/\x1b[2J")
        with patch("ioc_extract.management.commands.ioc_compare.stored_mails", return_value=[raw]), patch(
                "ioc_extract.management.commands.ioc_compare.analyzers_per_type", return_value={"ip": 1, "mail": 1}):
            out = StringIO()
            call_command("ioc_compare", "--values", stdout=out)
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("10.0.0.1", out.getvalue())
        self.assertNotIn("bob@partner.com", out.getvalue())


@patch("ioc_extract.store._own_domains", return_value=["corp.com"])
class SecondReviewTests(TestCase):
    def test_no_company_address_comes_back_through_the_old_reading(self, _):
        import json
        import tempfile
        from pathlib import Path

        from settings.models import WatcherLegitDomain
        WatcherLegitDomain.objects.create(domain=Domain.objects.create(value="partner.com"))
        old = json.dumps({"body_email": ["a@partner.com", "b@other.org"]})
        with tempfile.TemporaryDirectory() as workdir:
            Path(workdir, "m.eml").write_bytes(Body.raw("x " * 100))
            for name, broken in (("cut", patch("ioc_extract.extract.MAX_CHARS", 30)),
                                 ("failed", patch("ioc_extract.store.run", side_effect=RuntimeError))):
                with self.subTest(name), config("new"), broken, patch(
                        "mail_feeder.utils.email_observables.services.email_analysis", return_value=old):
                    result = EmailObservablesService().extract_observables("m", {}, workdir)
                    mails = {a.data for a in result.artifacts if a.dataType == "mail"}
                    self.assertEqual(mails, {"b@other.org"})

    def test_a_deny_listed_subdomain_of_an_own_domain_is_analyzed(self, _):
        from settings.models import DenyListDomain
        DenyListDomain.objects.create(domain=Domain.objects.create(value="Bad.Corp.com"))
        sent = {v for _k, v, _p in store.artifacts(store.run(Body.raw(
            "https://bad.corp.com/a https://good.corp.com/b")))}
        self.assertIn("https://bad.corp.com/a", sent)
        self.assertNotIn("https://good.corp.com/b", sent)

    def test_labels_follow_the_launcher(self, _):
        from ip_process.models import IP
        from settings.models import AllowListIp, DenyListDomain
        AllowListDomain.objects.create(domain=Domain.objects.create(value="Listed.org"))
        AllowListDomain.objects.create(domain=Domain.objects.create(value="wide.org"), include_subdomains=True)
        DenyListDomain.objects.create(domain=Domain.objects.create(value="bad.wide.org"))
        AllowListIp.objects.create(ip=IP.objects.create(address="45.77.12.9"))
        reasons = {f.value: f.reason for f in store.run(Body.raw(
            "https://listed.org/a https://listed.org:8443/b https://bad.wide.org/c http://45.77.12.9/d")).findings
            if f.kind == "url"}
        self.assertEqual(reasons, {"https://listed.org/a": "allow-listed", "https://listed.org:8443/b": "",
                                   "https://bad.wide.org/c": "", "http://45.77.12.9/d": "allow-listed"})

    def test_compare_counts_the_old_reading_of_a_cut_mail(self, _):
        raw = Body.raw("x " * 100 + "https://evil-bank.com/a")
        with patch("ioc_extract.management.commands.ioc_compare.stored_mails", return_value=[raw]), patch(
                "ioc_extract.management.commands.ioc_compare.analyzers_per_type", return_value={"url": 1}), patch(
                "ioc_extract.extract.MAX_CHARS", 30):
            out = StringIO()
            call_command("ioc_compare", "--values", stdout=out)
        self.assertNotIn("- url", out.getvalue())

    def test_only_the_url_of_a_qr_code_is_analyzed(self, _):
        mail = new_mail()
        store.save_qr(mail, ["https://qr-two.com/x"])
        self.assertEqual({(s.indicator.kind, s.decision) for s in Sighting.objects.filter(mail=mail)},
                         {("url", "analyze"), ("domain", "record")})


@patch("ioc_extract.store._own_domains", return_value=["corp.com"])
class RecordModeTests(TestCase):
    def extract(self, mode, raw=RAW):
        with tempfile.TemporaryDirectory() as workdir, config(mode):
            with open(os.path.join(workdir, "m.eml"), "wb") as handle:
                handle.write(raw)
            return EmailObservablesService().extract_observables("m", {"mailFormat": "eml"}, workdir)

    def test_record_changes_no_artifact_and_keeps_the_findings(self, _):
        old, recorded = self.extract("old"), self.extract("record")
        self.assertEqual(sorted((a.dataType, a.data) for a in recorded.artifacts),
                         sorted((a.dataType, a.data) for a in old.artifacts))
        self.assertIsNone(old.findings)
        self.assertIn(("cve", "CVE-2026-12345"), {(f.kind, f.value) for f in recorded.findings})

    def test_a_failing_extractor_changes_nothing_in_record_mode(self, _):
        old = self.extract("old")
        with patch("ioc_extract.store.run", side_effect=RuntimeError):
            recorded = self.extract("record")
        self.assertEqual(len(recorded.artifacts), len(old.artifacts))
        self.assertIsNone(recorded.findings)

    def test_modes(self, _):
        for value, mode, saves in (("old", "old", False), ("record", "record", True), ("new", "new", True),
                                   ("nonsense", "old", False)):
            with config(value):
                self.assertEqual((store.mode(), store.saves(), store.enabled()), (mode, saves, mode == "new"))

    def test_a_mark_survives_a_new_reading_and_the_cleanup(self, _):
        mail = new_mail()
        findings = store.run(RAW).findings
        store.save(mail, findings)
        indicator = Indicator.objects.get(kind="cve")
        self.assertTrue(store.review(mail, indicator.pk, True, None))
        store.save(mail, findings)
        self.assertEqual(Review.objects.get().real, True)
        store.save(mail, [f for f in findings if f.kind != "cve"])
        Indicator.objects.update(last_seen=timezone.now() - timedelta(days=2))
        store.purge_orphans()
        self.assertEqual(Review.objects.get().indicator_id, indicator.pk)

    def test_rows_have_one_line_per_value_with_the_strongest_decision(self, _):
        mail = new_mail()
        store.save(mail, store.run(RAW).findings)
        Sighting.objects.create(indicator=Indicator.objects.get(kind="cve"), mail=mail, place="subject",
                                decision="rejected", reason="made up", extractor_version=1)
        rows = {(r["kind"], r["value"]): r for r in store.rows(mail)}
        cve = rows["cve", "CVE-2026-12345"]
        self.assertEqual((cve["decision"], cve["reason"], cve["places"], cve["real"]),
                         ("record", "", ["subject", "text"], None))
        self.assertEqual(len(rows), Indicator.objects.filter(sightings__mail=mail).distinct().count())

    def test_record_keeps_the_findings_of_an_outlook_mail(self, _):
        with tempfile.TemporaryDirectory() as root, config("record"), \
                patch("mail_feeder.utils.email_observables.services.FILE_TEMP_PATH", root):
            workdir = os.path.join(root, "m")
            os.mkdir(workdir)
            for name, data in (("m.eml", RAW), ("m.msg", b"made-up outlook file")):
                with open(os.path.join(workdir, name), "wb") as handle:
                    handle.write(data)
            found = EmailObservablesService().extract_observables("m", {"mailFormat": "msg"}, workdir).findings
        self.assertIn("cve", {f.kind for f in found})

    def test_record_keeps_the_findings_of_a_qr_code(self, _):
        from unittest.mock import MagicMock

        from mail_feeder.email_handler.email_handler import EmailHandlerService

        mail, handler = new_mail(), MagicMock()
        handler.preview_renderer.scan_qr.return_value = ["https://qr-bad.com/x"]
        with config("record"):
            EmailHandlerService._record_qr_codes(handler, mail, b"png")
        self.assertTrue(Sighting.objects.filter(mail=mail, place="qr", indicator__kind="url").exists())

    def test_a_marked_value_goes_with_its_mail(self, _):
        mail = new_mail()
        store.save(mail, store.run(RAW).findings)
        store.review(mail, Indicator.objects.get(kind="cve").pk, True, None)
        mail.delete()
        Indicator.objects.update(last_seen=timezone.now() - timedelta(days=2))
        store.purge_orphans()
        self.assertFalse(Review.objects.exists() or Indicator.objects.exists())
