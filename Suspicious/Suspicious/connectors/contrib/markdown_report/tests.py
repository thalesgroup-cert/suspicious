"""End-to-end unit and integration tests for the built-in `markdown_report` connector."""
from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import Group, User
from django.test import SimpleTestCase, TestCase

from case_handler.lifecycle import LifecycleState
from case_handler.models import (
    Case,
    CaseComment,
    ObservableGroup,
    ObservableGroupArtifact,
    Status,
)
from common.storage import FakeObjectStore, HealthStatus as StoreHealthStatus, StoreError
from connectors.base import (
    EVENT_CASE_CREATED,
    EVENT_CASE_FINALISED,
    EVENT_CASE_MODIFIED,
    CaseEvent,
)
from connectors.contrib import BUILTIN_CONNECTOR_PATHS
from connectors.contrib.markdown_report import MarkdownReportConnector, NAME, service
from connectors.delivery import RetryableDeliveryError, deliver_now
from connectors.dispatch import emit
from connectors.events import build_case_event
from connectors.models import ConnectorDelivery, ConnectorLink, ConnectorState
from connectors.registry import ConnectorRegistry, registry
from cortex_job.models import Analyzer, AnalyzerReport
from ip_process.models import IP
from profiles.models import UserReportTemplate
from profiles.profiles_utils.template_storage import store_user_template

_STORE_PATCHES = (
    "connectors.contrib.markdown_report.service.get_store",
    "profiles.profiles_utils.template_storage.get_store",
    "common.storage.get_store",
)


class ManifestAndDiscoveryTests(SimpleTestCase):
    """Verify manifest validity, schema types, and auto-discovery in BUILTIN_CONNECTOR_PATHS."""

    def test_builtin_connector_path_declared_and_discoverable(self):
        self.assertIn(
            "connectors.contrib.markdown_report.connector:MarkdownReportConnector",
            BUILTIN_CONNECTOR_PATHS,
        )
        fresh = ConnectorRegistry()
        fresh.discover()
        self.assertIn(NAME, fresh.names())
        self.assertIs(fresh.get(NAME), MarkdownReportConnector)
        self.assertNotIn(
            "connectors.contrib.markdown_report.connector:MarkdownReportConnector",
            fresh.errors,
        )

    def test_manifest_contract_and_subscribed_events(self):
        m = MarkdownReportConnector.manifest
        m.validate()
        self.assertEqual(m.name, "markdown_report")
        self.assertEqual(m.category, "Reporting")
        self.assertFalse(m.enabled_by_default)
        self.assertEqual(
            m.events,
            (EVENT_CASE_FINALISED, EVENT_CASE_MODIFIED, EVENT_CASE_CREATED),
        )
        fields = {f.key: f for f in m.config_schema}
        for expected_key in (
            "default_template_path",
            "reports_bucket",
            "key_prefix",
            "regenerate_on_modified",
            "generate_on_allowlisted_create",
            "use_case_owner_template",
            "include_internal_comments",
            "fallback_on_error",
            "ui_base_url",
            "default_tlp",
            "default_pap",
        ):
            self.assertIn(expected_key, fields)


class HealthCheckTests(SimpleTestCase):
    """Verify `health_check()` probes config, templates, and ObjectStore without ever raising."""

    def test_health_check_ok_with_healthy_store(self):
        store = FakeObjectStore()
        with mock.patch("connectors.contrib.markdown_report.service.get_store", return_value=store):
            status = MarkdownReportConnector({}).health_check()
        self.assertTrue(status.ok)
        self.assertIn("suspicious-reports", status.detail)

    def test_health_check_reports_unhealthy_store_or_bad_config_without_raising(self):
        bad_store = mock.MagicMock()
        bad_store.health.return_value = StoreHealthStatus(ok=False, detail="S3 connection refused")
        with mock.patch("connectors.contrib.markdown_report.service.get_store", return_value=bad_store):
            st_down = MarkdownReportConnector({}).health_check()
        self.assertFalse(st_down.ok)
        self.assertIn("unhealthy", st_down.detail)

        store = FakeObjectStore()
        with mock.patch("connectors.contrib.markdown_report.service.get_store", return_value=store):
            st_prefix = MarkdownReportConnector({"key_prefix": "../escape"}).health_check()
            self.assertFalse(st_prefix.ok)

            st_url = MarkdownReportConnector({"ui_base_url": "ftp://bad-url"}).health_check()
            self.assertFalse(st_url.ok)

            with tempfile.TemporaryDirectory() as tmp_dir:
                global_dir = Path(tmp_dir)
                st_traversal = service.check_health(
                    {"default_template_path": "../outside.md.j2"},
                    allowed_global_dir=global_dir,
                )
                self.assertFalse(st_traversal.ok)

                (global_dir / "forbidden.md.j2").write_text(
                    "{% include 'secret.j2' %}", encoding="utf-8"
                )
                st_ast = service.check_health(
                    {"default_template_path": "forbidden.md.j2"},
                    allowed_global_dir=global_dir,
                )
                self.assertFalse(st_ast.ok)


class MarkdownReportConnectorIntegrationTests(TestCase):
    """End-to-end integration tests: `case_finalised`, `ConnectorLink` idempotence,
    *Redo analysis*, `case_modified`, allow-listed `case_created`, RBAC, and Fail-Safe fallback.
    """

    def setUp(self):
        registry.discover()
        self.store = FakeObjectStore()
        for target in _STORE_PATCHES:
            p = mock.patch(target, return_value=self.store)
            p.start()
            self.addCleanup(p.stop)

        self.reporter = User.objects.create_user(
            username="reporter_e2e", email="rep@corp.test", password="pw-123456789"
        )
        self.analyst = User.objects.create_user(
            username="analyst_e2e", email="soc@corp.test", password="pw-123456789"
        )
        cert_group, _ = Group.objects.get_or_create(name="CERT")
        self.analyst.groups.add(cert_group)

    def _create_finalised_case(
        self,
        *,
        results: str = "Dangerous",
        score: float = 90.0,
        confidence: float = 85.0,
        ip_addr: str = "203.0.113.55",
    ) -> Case:
        grp = ObservableGroup.objects.create()
        ip_obj = IP.objects.create(address=ip_addr)
        ObservableGroupArtifact.objects.create(group=grp, artifact_type="IP", ip=ip_obj)
        case = Case.objects.create(
            description="Automated C2 alert investigation",
            reporter=self.reporter,
            observable_group=grp,
            status=Status.DONE,
            lifecycle_state=LifecycleState.FINALIZED,
            results=results,
            final_score=score,
            final_confidence=confidence,
            verdict_rationale=["Authoritative feed matched C2 infrastructure."],
        )
        vt = Analyzer.objects.get_or_create(
            name="VirusTotal_GetReport_3_1",
            defaults={"analyzer_cortex_id": "vt-ip", "tier": 1},
        )[0]
        AnalyzerReport.objects.create(
            cortex_job_id=f"job-{case.id}",
            type="ip",
            status="Success",
            analyzer=vt,
            ip=ip_obj,
            level="malicious" if results == "Dangerous" else "safe",
            confidence=int(confidence),
            score=10 if results == "Dangerous" else 0,
            report_summary={},
            report_taxonomy={},
            report_full={},
            enrichment={"source": "virustotal", "malicious_count": 25, "total": 90},
        )
        return case

    def test_end_to_end_emit_case_finalised_writes_report_and_records_delivery(self):
        ConnectorState.objects.update_or_create(name=NAME, defaults={"enabled": True})
        case = self._create_finalised_case()

        with mock.patch("settings.config.get_section", return_value={}):
            with self.captureOnCommitCallbacks(execute=True):
                emit(EVENT_CASE_FINALISED, case)

        delivery = ConnectorDelivery.objects.get(connector=NAME, event=EVENT_CASE_FINALISED, case_id=case.id)
        self.assertEqual(delivery.status, ConnectorDelivery.STATUS_SUCCESS)

        expected_key = f"reports/cases/{case.id}/report-{case.id}.md"
        self.assertTrue(self.store.bucket_exists(service.DEFAULT_REPORTS_BUCKET))
        info = self.store.stat(service.DEFAULT_REPORTS_BUCKET, expected_key)
        self.assertGreater(info.size, 0)

        archived_md = service.read_stored_report(case.id)
        self.assertIn(f"# Case #{case.id}: Dangerous", archived_md)
        self.assertIn("`203.0.113.55`", archived_md)
        self.assertIn("Authoritative feed matched C2 infrastructure.", archived_md)

        link = ConnectorLink.objects.get(connector=NAME, case_id=case.id)
        parsed_key, parsed_digest = service.parse_remote_id(link.remote_id)
        self.assertEqual(parsed_key, expected_key)
        self.assertEqual(len(parsed_digest), 64)

    def test_connector_link_idempotence_skips_duplicate_and_rolls_back_on_store_error(self):
        case = self._create_finalised_case()
        event = build_case_event(EVENT_CASE_FINALISED, case)
        connector = MarkdownReportConnector({})

        with mock.patch.object(self.store, "put", wraps=self.store.put) as put_spy:
            connector.on_case_finalised(event)
            first_remote_id = ConnectorLink.objects.get(connector=NAME, case_id=case.id).remote_id
            self.assertEqual(put_spy.call_count, 1)

            # Replaying the exact same finalised state must NOT re-upload to S3
            connector.on_case_finalised(event)
            self.assertEqual(put_spy.call_count, 1)
            self.assertEqual(ConnectorLink.objects.filter(connector=NAME, case_id=case.id).count(), 1)
            self.assertEqual(
                ConnectorLink.objects.get(connector=NAME, case_id=case.id).remote_id,
                first_remote_id,
            )

        # Transient storage failure on a fresh case rolls back ConnectorLink and triggers retry
        case2 = self._create_finalised_case(ip_addr="198.51.100.88")
        payload2 = build_case_event(EVENT_CASE_FINALISED, case2).to_dict()
        with mock.patch("settings.config.get_section", return_value={}), mock.patch.object(
            self.store, "put", side_effect=StoreError("unavailable", "S3 timeout")
        ):
            with self.assertRaises(RetryableDeliveryError):
                deliver_now(NAME, EVENT_CASE_FINALISED, payload2, attempt=1)

        self.assertFalse(ConnectorLink.objects.filter(connector=NAME, case_id=case2.id).exists())

        # Subsequent retry succeeds cleanly
        with mock.patch("settings.config.get_section", return_value={}):
            deliver_now(NAME, EVENT_CASE_FINALISED, payload2, attempt=2)
        self.assertTrue(ConnectorLink.objects.filter(connector=NAME, case_id=case2.id).exists())

    def test_regeneration_after_redo_analysis_and_case_modified(self):
        case = self._create_finalised_case(results="Suspicious", score=55.0, confidence=60.0)
        connector = MarkdownReportConnector({"regenerate_on_modified": True})

        connector.on_case_finalised(build_case_event(EVENT_CASE_FINALISED, case))
        link_v1 = ConnectorLink.objects.get(connector=NAME, case_id=case.id).remote_id
        md_v1 = service.read_stored_report(case.id)
        self.assertIn(f"# Case #{case.id}: Suspicious", md_v1)

        # 1. Simulate Redo analysis producing a new Dangerous verdict & rationale on re-finalisation
        case.results = "Dangerous"
        case.final_score = 96.0
        case.final_confidence = 94.0
        case.analysis_done = 2
        case.verdict_rationale = ["Redo sandbox detonation confirmed C2 callback."]
        case.save()

        connector.on_case_finalised(build_case_event(EVENT_CASE_FINALISED, case))
        link_v2 = ConnectorLink.objects.get(connector=NAME, case_id=case.id).remote_id
        md_v2 = service.read_stored_report(case.id)
        self.assertNotEqual(link_v1, link_v2)
        self.assertIn(f"# Case #{case.id}: Dangerous", md_v2)
        self.assertIn("Redo sandbox detonation confirmed C2 callback.", md_v2)

        # 2. Simulate analyst manual verdict override (`case_modified`) -> updates archived report
        case.results = "Safe"
        case.final_score = 0.0
        case.final_confidence = 99.0
        case.verdict_rationale = ["Analyst verified false positive internally."]
        case.save()

        connector.on_case_modified(build_case_event(EVENT_CASE_MODIFIED, case))
        link_v3 = ConnectorLink.objects.get(connector=NAME, case_id=case.id).remote_id
        md_v3 = service.read_stored_report(case.id)
        self.assertNotEqual(link_v2, link_v3)
        self.assertIn(f"# Case #{case.id}: Safe", md_v3)

        # 3. When `regenerate_on_modified=False`, `case_modified` is a no-op
        case.verdict_rationale = ["Should not trigger regeneration"]
        case.save()
        MarkdownReportConnector({"regenerate_on_modified": False}).on_case_modified(
            build_case_event(EVENT_CASE_MODIFIED, case)
        )
        self.assertEqual(
            ConnectorLink.objects.get(connector=NAME, case_id=case.id).remote_id,
            link_v3,
        )

    def test_allowlisted_case_created_hook_and_non_final_case_filtering(self):
        # 1. Normal newly created case in "On Going" / CREATED state is ignored without DB/S3 writes
        ongoing = Case.objects.create(
            description="Pending Cortex jobs",
            reporter=self.reporter,
            status=Status.ONGOING,
            lifecycle_state=LifecycleState.ANALYZING,
            results="Inconclusive",
        )
        connector = MarkdownReportConnector({"generate_on_allowlisted_create": True})
        connector.on_case_created(build_case_event(EVENT_CASE_CREATED, ongoing))
        connector.on_case_finalised(build_case_event(EVENT_CASE_FINALISED, ongoing))
        self.assertFalse(ConnectorLink.objects.filter(connector=NAME, case_id=ongoing.id).exists())

        # 2. Allow-listed submission born directly in `status="Done"` / `FINALIZED` generates report on `case_created`
        allowlisted = Case.objects.create(
            description="Trusted internal domain",
            reporter=self.reporter,
            status=Status.DONE,
            lifecycle_state=LifecycleState.FINALIZED,
            results="AllowListed",
            is_allowlisted=True,
            list_reason="Matched corporate allowlist",
        )
        ev_created = CaseEvent(
            event=EVENT_CASE_CREATED,
            case_id=allowlisted.id,
            status=Status.DONE,
            results="AllowListed",
            final_score=0.0,
            confidence=100.0,
            reporter_email=self.reporter.email,
            created_at="2026-11-30T09:00:00Z",
        )
        connector.on_case_created(ev_created)
        self.assertTrue(ConnectorLink.objects.filter(connector=NAME, case_id=allowlisted.id).exists())
        self.assertIn(f"# Case #{allowlisted.id}: AllowListed", service.read_stored_report(allowlisted.id))

    def test_rbac_policy_and_failsafe_fallback_on_corrupted_user_or_global_template(self):
        case = self._create_finalised_case()
        CaseComment.objects.create(
            case=case, author=self.reporter, body="PUBLIC_COMMENT_BODY", is_internal=False
        )
        CaseComment.objects.create(
            case=case, author=self.analyst, body="INTERNAL_SOC_ONLY_BODY", is_internal=True
        )

        # Upload a personal template for the case owner that prints comments
        valid_owner = store_user_template(
            self.reporter.id,
            "OWNER_TPL comments={% for c in comments %}[{{ c.body }}]{% endfor %}\n",
        )
        ut = UserReportTemplate.objects.create(
            user=self.reporter,
            name="owner.md.j2",
            object_key=valid_owner.object_key,
            sha256=valid_owner.sha256,
            size_bytes=valid_owner.size_bytes,
            is_active=True,
        )

        # 1. With `include_internal_comments=False` + `use_case_owner_template=True`, internal notes are excluded
        cfg_restricted = {
            "use_case_owner_template": True,
            "include_internal_comments": False,
        }
        MarkdownReportConnector(cfg_restricted).on_case_finalised(
            build_case_event(EVENT_CASE_FINALISED, case)
        )
        md_restricted = service.read_stored_report(case.id, cfg_restricted)
        self.assertIn("OWNER_TPL", md_restricted)
        self.assertIn("PUBLIC_COMMENT_BODY", md_restricted)
        self.assertNotIn("INTERNAL_SOC_ONLY_BODY", md_restricted)

        # 2. Corrupt BOTH the user's stored S3 template AND the configured global template -> Fail-Safe falls back to built-in!
        self.store.delete("suspicious-templates", ut.object_key)
        with tempfile.TemporaryDirectory() as tmp_dir:
            global_dir = Path(tmp_dir)
            (global_dir / "broken_global.md.j2").write_text(
                "{{ '' | attr('__class__') }}", encoding="utf-8"
            )
            cfg_failsafe = {
                "use_case_owner_template": True,
                "default_template_path": "broken_global.md.j2",
                "fallback_on_error": True,
            }
            artifact = service.render_for_archival(
                case, cfg_failsafe, allowed_global_dir=global_dir
            )
            self.assertEqual(artifact.template_origin, "builtin_default")
            self.assertIn(f"# Case #{case.id}: Dangerous", artifact.markdown)

    def test_archival_template_with_analyzer_reports_dig_header_get_and_lightweight_state_digest(self):
        from api.utils.case_report_jinja import load_builtin_default_template
        from api.utils.case_report_model import build_case_report
        from url_process.models import URL

        grp = ObservableGroup.objects.create()
        url_obj = URL.objects.create(address="https://dropper.evil.test/stage1")
        ObservableGroupArtifact.objects.create(group=grp, artifact_type="URL", url=url_obj)
        case = Case.objects.create(
            description="Phishing chain with UrlScan & VirusTotal reports",
            reporter=self.reporter,
            observable_group=grp,
            status=Status.DONE,
            lifecycle_state=LifecycleState.FINALIZED,
            results="Dangerous",
            final_score=94.0,
            final_confidence=91.0,
        )
        urlscan = Analyzer.objects.create(
            name="Urlscan_io_Scan", analyzer_cortex_id="us-conn-1", tier=1
        )
        us_rep = AnalyzerReport.objects.create(
            cortex_job_id="job-conn-us-1",
            type="url",
            status="Success",
            analyzer=urlscan,
            url=url_obj,
            level="malicious",
            confidence=92,
            score=9.5,
            report_summary={},
            report_taxonomy={},
            report_full={
                "_id": "us-conn-scan-1",
                "screenshot": "A" * 50_000,
                "data": {
                    "requests": [
                        {
                            "request": {
                                "request": {
                                    "url": "https://dropper.evil.test/stage1",
                                    "headers": {
                                        "Referer": "https://lure-mail.evil.test/click",
                                    },
                                }
                            }
                        }
                    ]
                },
            },
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            global_dir = Path(tmp_dir)
            (global_dir / "soc_cortex.md.j2").write_text(
                "# Case #{{ report.case_id }}\n"
                "{% for rep in analyzers_by_name['Urlscan_io_Scan'] %}"
                "SCAN={{ rep.full | dig('_id') }}\n"
                "{% for req_item in (rep.full | dig('data', 'requests')) or [] %}"
                "REF={{ (req_item | dig('request', 'request', 'headers')) | header_get('referer') | defang }}\n"
                "{% endfor %}"
                "{% endfor %}",
                encoding="utf-8",
            )
            cfg = {"default_template_path": "soc_cortex.md.j2", "include_internal_comments": True}
            artifact = service.render_for_archival(case, cfg, allowed_global_dir=global_dir)
            service.persist_report_artifact(artifact, case=case)

            stored_md = service.read_stored_report(case.id, cfg)
            self.assertEqual(artifact.template_origin, "global_file")
            self.assertIn("SCAN=us-conn-scan-1", stored_md)
            self.assertIn("REF=hxxps[:]//lure-mail[.]evil[.]test/click", stored_md)

        # Verify `compute_case_state_digest` uses a lightweight AnalyzerReport fingerprint
        # (independent of multi-KB `report_full` internals, yet sensitive to new jobs/score changes).
        builtin = load_builtin_default_template()
        rep_model = build_case_report(case, None, elevated=True)
        d1 = service.compute_case_state_digest(
            case, rep_model, resolved_template=builtin, elevated=True
        )
        us_rep.report_full = {**us_rep.report_full, "extra_blob": "Z" * 40_000}
        us_rep.save(update_fields=["report_full"])
        d2 = service.compute_case_state_digest(
            case, rep_model, resolved_template=builtin, elevated=True
        )
        self.assertEqual(d1, d2)

        # New Cortex job / changed score on Redo analysis produces a distinct state_digest
        AnalyzerReport.objects.create(
            cortex_job_id="job-conn-us-2",
            type="url",
            status="Success",
            analyzer=urlscan,
            url=url_obj,
            level="safe",
            confidence=95,
            score=0.0,
            report_summary={},
            report_taxonomy={},
            report_full={},
        )
        d3 = service.compute_case_state_digest(
            case, rep_model, resolved_template=builtin, elevated=True
        )
        self.assertNotEqual(d1, d3)
