from io import StringIO
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase

from ioc_extract import store
from ioc_extract.models import Indicator
from ioc_extract.tests.test_store import RAW, new_mail

COMMAND = "ioc_extract.management.commands.ioc_review_stats"


@patch("ioc_extract.store._own_domains", return_value=["corp.com"])
class ReviewStatsTests(TestCase):
    def setUp(self):
        with patch("ioc_extract.store._own_domains", return_value=["corp.com"]):
            self.mail = new_mail()
            store.save(self.mail, store.run(RAW).findings)
        for kind, value, real in (("url", "https://evil-bank.com/a", True), ("cve", "CVE-2026-12345", False),
                                  ("domain", "evil-bank.com", True)):
            store.review(self.mail, Indicator.objects.get(kind=kind, value=value).pk, real, None)

    def stats(self, raw=RAW):
        out = StringIO()
        with patch(f"{COMMAND}.raw_mail", return_value=raw):
            call_command("ioc_review_stats", stdout=out)
        return out.getvalue()

    def lines(self, text):
        return [" ".join(line.split()) for line in text.splitlines()]

    def test_counts_by_type_decision_and_whether_the_old_extractor_finds_it(self, _):
        out = self.stats()
        lines = self.lines(out)
        self.assertIn("3 value(s) judged in 1 mail(s)", lines)
        self.assertIn("url analyze old too 1 1 0", lines)
        self.assertIn("cve record only new 1 0 1", lines)
        self.assertIn("text 3 2 1", lines)  # the url, its domain and the CVE were seen in the text
        self.assertNotIn("evil-bank", out)
        self.assertNotIn("CVE-2026", out)

    def test_a_mark_on_a_value_no_longer_found_is_left_out(self, _):
        store.save(self.mail, [])
        self.assertIn("0 value(s) judged in 0 mail(s)", self.lines(self.stats()))

    def test_a_mail_that_cannot_be_read_is_counted_apart(self, _):
        lines = self.lines(self.stats(raw=None))
        self.assertIn("url analyze unknown 1 1 0", lines)

    def test_a_qr_text_the_old_pipeline_never_sends_counts_as_new(self, _):
        store.save_qr(self.mail, ["www.qr-only.com/a", "https://qr-web.com/b"])
        for value in ("http://www.qr-only.com/a", "https://qr-web.com/b"):
            store.review(self.mail, Indicator.objects.get(kind="url", value=value).pk, True, None)
        lines = self.lines(self.stats())
        self.assertIn("url analyze old too 2 2 0", lines)  # the link in the text and the web QR code
        self.assertIn("url record only new 1 1 0", lines)
