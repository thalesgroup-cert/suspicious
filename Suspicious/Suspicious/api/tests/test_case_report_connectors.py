"""The case report (Markdown and HTML) carries what the built-in connectors add: address checks, look-alike and age facts,
and Watcher. Reporters get sentences; the details are for analysts."""
from django.test import SimpleTestCase, override_settings
from django.urls import reverse

from api.tests.test_domain_context import AboutDomainsTest
from api.utils.case_report_model import build_block
from api.utils.report_connectors import (
    LOOKALIKE, URL_EVIDENCE, WATCHER_DETECTION, connector_details, connector_findings,
)
from datetime import datetime, timezone as tz


def src(name, result, *, failed=False, verdict="no-data", tier=3):
    return {"name": name, "tier": tier, "verdict": verdict, "confidence": None, "failed": failed, "evidence": "",
            "enrichment": None, "report": {"results": [result]}}


EVIDENCE = src(URL_EVIDENCE, {"points": 22, "mode": "log", "facts": [
    {"key": "userinfo_domain", "group": "obfuscation", "points": 12, "reason": "a domain-like name before the @, the real host is after it"},
    {"key": "free_hosting", "group": "host", "points": 4, "reason": "a site on a host anyone can register under (github.io)"}]})
LOOK = src(LOOKALIKE, {"company_domain": "meridiangroup.com", "kind": "homoglyph", "domain": "meridlangroup.com"}, verdict="suspicious")
AGE = src("Domain_Age_RDAP_1_0", {"threat": "young domain", "registered": "2026-11-25", "days": 7}, verdict="suspicious")
DETECT = src(WATCHER_DETECTION, {"status": "confirmed", "source": "dnstwist", "imitates": "meridiangroup.com", "counts": False}, verdict="no-data", tier=2)


class ConnectorRowsTest(SimpleTestCase):
    def titles(self, sources, elevated=False):
        return {g.title: g.rows for g in connector_details(sources, elevated=elevated)}

    def test_each_connector_gets_its_table(self):
        t = self.titles([EVIDENCE, LOOK, AGE, DETECT], elevated=True)
        self.assertEqual(set(t), {"Address checks", "Look-alike of our domains", "Domain age", "Watcher detection"})
        self.assertEqual(t["Address checks"][0], ("Total", "22 points (recorded, not counted in the verdict yet)"))
        self.assertIn(("a site on a host anyone can register under (github.io)", "4 points"), t["Address checks"])
        self.assertEqual(t["Domain age"], [("Registered", "2026-11-25"), ("Age", "7 days")])
        self.assertIn(("Imitates", "meridiangroup.com"), t["Watcher detection"])
        self.assertIn(("Counts in the verdict", "No, recorded only"), t["Watcher detection"])

    def test_a_reporter_is_not_told_what_watcher_says_is_imitated(self):
        rows = self.titles([DETECT], elevated=False)["Watcher detection"]
        self.assertNotIn("Imitates", [k for k, _ in rows])
        self.assertNotIn("meridiangroup.com", str(rows))

    def test_findings_are_one_line_each_and_capped(self):
        found = connector_findings([EVIDENCE, LOOK, AGE, DETECT])
        self.assertEqual(len(found), 3)  # four connectors, three lines at most
        self.assertEqual(found[0], "Watcher has confirmed this domain as a look-alike of one of ours")
        self.assertIn("Imitates our domain meridiangroup.com (homoglyph)", found)
        self.assertEqual(connector_findings([EVIDENCE]), ["Address checks: a domain-like name before the @, the real host is after it"])

    def test_failed_empty_and_malformed_reports_say_nothing(self):
        bad = [dict(EVIDENCE, failed=True), src(LOOKALIKE, {}), {"name": URL_EVIDENCE, "report": "nope"}, {"name": DETECT["name"]}]
        self.assertEqual(connector_details(bad, elevated=True), [])
        self.assertEqual(connector_findings(bad), [])

    def test_an_unconfirmed_detection_is_not_a_finding(self):
        self.assertEqual(connector_findings([src(WATCHER_DETECTION, {"status": "suspected"})]), [])

    def test_a_block_carries_the_rows_and_findings(self):
        row = {"type": "url", "value": "https://a.b@x.github.io/", "verdict": {"band": "Suspicious", "confidence": 60, "rationale": []},
               "sources": [EVIDENCE, LOOK], "derived_from": None}
        block = build_block(row, now=datetime(2026, 12, 2, tzinfo=tz.utc), elevated=False)
        self.assertIn("Address checks", [g.title for g in block.details])
        self.assertTrue(any(f.startswith("Imitates our domain") for f in block.findings))


@override_settings(ROOT_URLCONF="suspicious.urls")
class ReportWatcherSectionTest(AboutDomainsTest):
    """Download the report as the reporter and as an analyst; Markdown and HTML say the same thing."""

    def fetch(self, user, kind="markdown", case=None):
        self.client.force_authenticate(user)
        name = "case-report-markdown" if kind == "markdown" else "case-report"
        resp = self.client.get(reverse(name, args=[(case or self.case).pk]))
        self.assertEqual(resp.status_code, 200)
        return resp.content.decode()

    def test_the_reporter_gets_sentences_in_both_formats(self):
        for kind in ("markdown", "html"):
            text = self.fetch(self.reporter, kind)
            self.assertIn("Watcher", text)
            self.assertIn("Our security team has flagged this domain as suspicious.", text)
            for secret in ("Reg Inc", "Malicious", "takedown", "UDRP"):
                self.assertNotIn(secret, text, (kind, secret))

    def test_an_analyst_gets_the_details_in_both_formats(self):
        for kind in ("markdown", "html"):
            text = self.fetch(self.analyst, kind)
            self.assertIn("Reg Inc", text, kind)
            self.assertIn("Malicious (registered)", text, kind)
            self.assertIn("Takedown requested", text, kind)
        md = self.fetch(self.analyst, "markdown")
        self.assertIn("## Watcher", md)
        self.assertIn("`login.rated-five.test`", md)  # a domain sits in a code span, never autolinked

    def test_no_watcher_section_when_the_connectors_are_off_or_it_knows_nothing(self):
        from connectors.models import ConnectorState

        ConnectorState.objects.filter(name="watcher").update(enabled=False)
        self.assertNotIn("## Watcher", self.fetch(self.analyst, "markdown"))
        self.assertNotIn("<h2>Watcher</h2>", self.fetch(self.analyst, "html"))
        ConnectorState.objects.filter(name="watcher").update(enabled=True)
        from api.tests.test_url_ondemand import _build_case_with_non_file_ioc, _make_url

        other = _build_case_with_non_file_ioc(self.reporter, _make_url("https://unknown.test/"))
        self.assertNotIn("## Watcher", self.fetch(self.reporter, "markdown", other))

    def test_hostile_values_are_escaped_in_both_formats(self):
        from api.tests.test_url_ondemand import _build_case_with_non_file_ioc, _make_url
        from domain_process.models import Domain
        from settings.models import WatcherMonitoredDomain

        evil = "x<script>alert(1)</script>.test"
        WatcherMonitoredDomain.objects.create(domain=Domain.objects.create(value="hostile.test"), watcher_id=9,
                                              raw_payload={"legitimacy": 5, "registrar": evil})
        case = _build_case_with_non_file_ioc(self.reporter, _make_url("https://hostile.test/p?x=[a](javascript:1)"))
        self.assertNotIn("<script>", self.fetch(self.analyst, "html", case))
        self.assertIn("&lt;script&gt;", self.fetch(self.analyst, "html", case))
        md = self.fetch(self.analyst, "markdown", case)
        self.assertNotIn("<script>", md)
        self.assertIn("\\<script\\>", md)
