import base64
from io import StringIO
from unittest.mock import patch
from uuid import uuid4

from django.core.management import call_command
from django.test import SimpleTestCase, TestCase

from common.storage.fake import FakeObjectStore
from cortex_job.models import Analyzer, AnalyzerReport
from score_process.scoring.screenshots import lookyloo, registry
from url_process.models import URL

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
B64 = base64.b64encode(PNG).decode()


class StripTest(SimpleTestCase):
    def test_blanks_the_image_and_keeps_the_rest(self):
        full = {"screenshot": B64, "url": "http://x.test", "redirects": ["a", "b"]}
        out = lookyloo.strip(full)
        self.assertEqual(out, {"screenshot": "", "url": "http://x.test", "redirects": ["a", "b"]})
        self.assertEqual(full["screenshot"], B64)  # the input is not touched

    def test_finds_the_image_under_results_and_under_raw(self):
        self.assertEqual(lookyloo.strip({"results": {"screenshot": B64, "n": 1}}),
                         {"results": {"screenshot": "", "n": 1}})
        self.assertEqual(lookyloo.strip({"raw": B64}), {"raw": ""})

    def test_only_the_field_extract_uses_is_blanked(self):
        out = lookyloo.strip({"screenshot": B64, "raw": "keep me"})
        self.assertEqual(out, {"screenshot": "", "raw": "keep me"})

    def test_nothing_to_strip_returns_an_equal_value(self):
        for v in ({}, {"screenshot": ""}, {"a": 1}, None, [], "text"):
            self.assertEqual(lookyloo.strip(v), v)


def _report(name="Lookyloo_Screenshot", full=None):
    a = Analyzer.objects.create(name=name, analyzer_cortex_id=uuid4().hex)
    u = URL.objects.create(address=f"http://{uuid4().hex}.test")
    return AnalyzerReport.objects.create(
        cortex_job_id="j", type="url", status="Success", analyzer=a, url=u, level="info",
        confidence=0, score=0, report_summary={}, report_taxonomy={},
        report_full={"screenshot": B64, "url": "http://x.test"} if full is None else full,
    )


class StoreStripsTest(TestCase):
    @patch("score_process.scoring.screenshots.registry.get_store")
    def test_store_removes_the_image_from_report_full(self, get_store):
        get_store.return_value = store = FakeObjectStore()
        r = _report()
        registry.store(r, PNG)
        r.refresh_from_db()
        self.assertEqual(r.report_full, {"screenshot": "", "url": "http://x.test"})
        with store.open(r.screenshot_bucket, r.screenshot_key) as s:
            self.assertEqual(s.read(), PNG)

    @patch("score_process.scoring.screenshots.registry.get_store")
    def test_a_failed_put_keeps_the_image(self, get_store):
        get_store.return_value = store = FakeObjectStore()
        store.put = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down"))
        r = _report()
        with self.assertRaises(RuntimeError):
            registry.store(r, PNG)
        r.refresh_from_db()
        self.assertEqual(r.report_full["screenshot"], B64)
        self.assertEqual(r.screenshot_key, "")

    @patch("score_process.scoring.screenshots.registry.get_store")
    def test_urlscan_report_full_is_left_alone(self, get_store):
        get_store.return_value = FakeObjectStore()
        full = {"task": {"screenshotURL": "https://urlscan.io/screenshots/x.png"}}
        r = _report("Urlscan.io_Scan", full)
        registry.store(r, PNG)
        r.refresh_from_db()
        self.assertEqual(r.report_full, full)


class StripCommandTest(TestCase):
    def setUp(self):
        self.store = FakeObjectStore()
        p = patch("score_process.management.commands.strip_report_screenshots.get_store",
                  return_value=self.store)
        p.start()
        self.addCleanup(p.stop)

    def _stored(self, **kw):
        r = _report(**kw)
        self.store.ensure_bucket("analyzer-screenshots")
        import io
        self.store.put("analyzer-screenshots", f"report-{r.id}.png", io.BytesIO(PNG), length=len(PNG))
        AnalyzerReport.objects.filter(pk=r.pk).update(
            screenshot_bucket="analyzer-screenshots", screenshot_key=f"report-{r.id}.png")
        r.refresh_from_db()
        return r

    def _run(self, *args):
        out = StringIO()
        call_command("strip_report_screenshots", *args, stdout=out)
        return out.getvalue()

    def test_strips_reports_whose_image_is_in_the_store(self):
        r = self._stored()
        self._run()
        r.refresh_from_db()
        self.assertEqual(r.report_full["screenshot"], "")
        self.assertEqual(r.report_full["url"], "http://x.test")

    def test_never_strips_when_the_stored_image_is_missing(self):
        r = self._stored()
        self.store.delete("analyzer-screenshots", r.screenshot_key)
        out = self._run()
        r.refresh_from_db()
        self.assertEqual(r.report_full["screenshot"], B64)
        self.assertIn("1 skipped", out)

    def test_dry_run_changes_nothing(self):
        r = self._stored()
        out = self._run("--dry-run")
        r.refresh_from_db()
        self.assertEqual(r.report_full["screenshot"], B64)
        self.assertIn("would strip 1", out)

    def test_skips_reports_with_no_stored_image_and_other_analyzers(self):
        a = _report()  # no screenshot_key
        b = self._stored(name="Urlscan.io_Scan", full={"screenshot": B64})
        self._run()
        a.refresh_from_db()
        b.refresh_from_db()
        self.assertEqual(a.report_full["screenshot"], B64)
        self.assertEqual(b.report_full["screenshot"], B64)

    def test_running_twice_is_a_no_op(self):
        self._stored()
        self._run()
        self.assertIn("stripped 0", self._run())
