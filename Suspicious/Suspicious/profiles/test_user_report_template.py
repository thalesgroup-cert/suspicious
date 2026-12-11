"""API, storage isolation, profile compatibility, and RBAC tests for per-user
Jinja2 Markdown report templates (`UserReportTemplate`, `/api/profile/report-template/`).
"""
from __future__ import annotations

from unittest import mock

from django.contrib.auth.models import Group, User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from ai_model.models import AiAssessment
from api.utils.case_report_jinja import MAX_TEMPLATE_BYTES
from case_handler.models import Case, CaseComment, CaseHasFileOrMail, CaseHasNonFileIocs
from common.storage import FakeObjectStore, StoreError
from connectors.models import ConnectorState
from cortex_job.models import Analyzer, AnalyzerReport
from mail_feeder.models import Mail
from url_process.models import URL
from profiles.models import CISOProfile, UserProfile, UserReportTemplate
from profiles.profiles_utils.template_storage import (
    DEFAULT_TEMPLATES_BUCKET,
    InvalidReportTemplate,
    delete_user_template,
    load_user_template,
    store_user_template,
    validate_user_template_key,
    verify_user_template,
)

_PATCH_TARGETS = (
    "profiles.profiles_utils.template_storage.get_store",
    "common.storage.get_store",
)


@override_settings(ROOT_URLCONF="suspicious.urls")
class UserReportTemplateApiAndRbacTests(TestCase):
    """End-to-end tests for GET/PUT/PATCH/DELETE, preview, storage isolation, profiles, and RBAC."""

    def setUp(self):
        self.store = FakeObjectStore()
        for target in _PATCH_TARGETS:
            patcher = mock.patch(target, return_value=self.store)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.alice = User.objects.create_user(
            username="alice", email="alice@corp.test", password="pw-alice-12345"
        )
        UserProfile.objects.create(
            user=self.alice,
            function="Engineer",
            gbu="Aero",
            country="FR",
            region="EU",
        )

        self.bob = User.objects.create_user(
            username="bob", email="bob@corp.test", password="pw-bob-12345"
        )
        UserProfile.objects.create(
            user=self.bob,
            function="Finance",
            gbu="Corp",
            country="FR",
            region="EU",
        )

        self.ciso_user = User.objects.create_user(
            username="charlie_ciso", email="ciso@corp.test", password="pw-ciso-12345"
        )
        CISOProfile.objects.create(
            user=self.ciso_user,
            function="CISO",
            gbu="Aero",
            country="FR",
            region="EU",
            scope="ALL",
        )
        ciso_group, _ = Group.objects.get_or_create(name="CISO")
        self.ciso_user.groups.add(ciso_group)

        self.cert_user = User.objects.create_user(
            username="dana_cert", email="cert@corp.test", password="pw-cert-12345"
        )
        cert_group, _ = Group.objects.get_or_create(name="CERT")
        self.cert_user.groups.add(cert_group)

    def _client_for(self, user: User | None) -> APIClient:
        client = APIClient()
        if user is not None:
            client.force_authenticate(user)
        return client

    def test_endpoints_require_authentication(self):
        anon = self._client_for(None)
        for method, path in (
            ("get", "/api/profile/report-template/"),
            ("put", "/api/profile/report-template/"),
            ("delete", "/api/profile/report-template/"),
            ("post", "/api/profile/report-template/preview/"),
        ):
            resp = getattr(anon, method)(path, {})
            self.assertIn(resp.status_code, (401, 403))

    def test_crud_lifecycle_json_and_multipart_with_old_object_cleanup(self):
        client = self._client_for(self.alice)

        # 1. Initial GET when no personal template exists
        r0 = client.get("/api/profile/report-template/")
        self.assertEqual(r0.status_code, 200)
        self.assertFalse(r0.json()["configured"])
        self.assertEqual(r0.json()["effective_source"], "builtin_default")

        # 2. PUT via JSON payload
        tpl_v1 = "# Custom V1 — Case #{{ report.case_id }} ({{ report.band }})\n"
        r1 = client.put(
            "/api/profile/report-template/",
            {"name": "alice_v1.md.j2", "content": tpl_v1, "is_active": True},
            format="json",
        )
        self.assertEqual(r1.status_code, 200)
        data1 = r1.json()
        self.assertTrue(data1["configured"])
        self.assertEqual(data1["name"], "alice_v1.md.j2")
        self.assertEqual(data1["content"], tpl_v1)
        self.assertEqual(data1["effective_source"], "user_custom")

        rec1 = UserReportTemplate.objects.get(user=self.alice)
        first_key = rec1.object_key
        self.assertTrue(first_key.startswith(f"templates/users/{self.alice.id}/"))
        self.assertTrue(verify_user_template(self.alice.id, first_key, expected_sha256=rec1.sha256))

        # 3. PUT via multipart file upload replaces object and deletes previous S3 key
        tpl_v2 = "# Custom V2 — Verdict {{ report.band | md_verdict(report.confidence) }}\n"
        upload = SimpleUploadedFile(
            "alice_v2.md.j2", tpl_v2.encode("utf-8"), content_type="text/markdown"
        )
        r2 = client.put(
            "/api/profile/report-template/",
            {"file": upload},
            format="multipart",
        )
        self.assertEqual(r2.status_code, 200)
        rec1.refresh_from_db()
        second_key = rec1.object_key
        self.assertNotEqual(first_key, second_key)
        self.assertFalse(verify_user_template(self.alice.id, first_key))
        self.assertTrue(verify_user_template(self.alice.id, second_key, expected_sha256=rec1.sha256))

        # 4. PATCH toggles is_active=False -> effective_source falls back to builtin_default
        r3 = client.patch(
            "/api/profile/report-template/",
            {"is_active": False},
            format="json",
        )
        self.assertEqual(r3.status_code, 200)
        self.assertFalse(r3.json()["is_active"])
        self.assertEqual(r3.json()["effective_source"], "builtin_default")

        # 5. GET returns persisted content
        r4 = client.get("/api/profile/report-template/")
        self.assertEqual(r4.status_code, 200)
        self.assertEqual(r4.json()["content"], tpl_v2)

        # 6. DELETE removes DB row and S3 object cleanly
        r5 = client.delete("/api/profile/report-template/")
        self.assertEqual(r5.status_code, 204)
        self.assertFalse(UserReportTemplate.objects.filter(user=self.alice).exists())
        with self.assertRaises(StoreError):
            self.store.stat(DEFAULT_TEMPLATES_BUCKET, second_key)

    def test_put_and_preview_reject_malicious_invalid_and_oversized_templates(self):
        client = self._client_for(self.alice)
        bad_payloads = [
            {"content": ""},
            {"content": "   \n  "},
            {"content": "{% include 'case_report/report.html' %}"},
            {"content": "{% extends 'base.md.j2' %}"},
            {"content": "{% import 'x.j2' as x %}"},
            {"content": "{% from 'x.j2' import y %}"},
            {"content": "{{ ''.__class__.__mro__[1].__subclasses__() }}"},
            {"content": "{{ '' | attr('__class__') }}"},
            {"content": "{% for i in range(5000) %}{{ i }}{% endfor %}"},
            {"content": "{% if report.band == 'Dangerous' %}unclosed"},
            {"content": "Null\x00Byte"},
            {"content": "A" * (MAX_TEMPLATE_BYTES + 10)},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=str(payload["content"])[:40]):
                put_resp = client.put("/api/profile/report-template/", payload, format="json")
                self.assertEqual(put_resp.status_code, 400)
                prev_resp = client.post(
                    "/api/profile/report-template/preview/", payload, format="json"
                )
                self.assertEqual(prev_resp.status_code, 400)

        # Invalid UTF-8 binary file upload
        bad_utf8 = SimpleUploadedFile("bad.md.j2", b"\xff\xfe\xfd\x80", content_type="application/octet-stream")
        resp_bin = client.put("/api/profile/report-template/", {"file": bad_utf8}, format="multipart")
        self.assertEqual(resp_bin.status_code, 400)
        self.assertFalse(UserReportTemplate.objects.filter(user=self.alice).exists())

    def test_strict_per_user_objectstore_isolation_and_tamper_detection(self):
        alice_obj = store_user_template(self.alice.id, "# Alice Private Template\n")
        bob_obj = store_user_template(self.bob.id, "# Bob Private Template\n")

        self.assertTrue(alice_obj.object_key.startswith(f"templates/users/{self.alice.id}/"))
        self.assertTrue(bob_obj.object_key.startswith(f"templates/users/{self.bob.id}/"))

        # Cross-user access or deletion is strictly forbidden
        with self.assertRaises(PermissionError):
            load_user_template(self.alice.id, bob_obj.object_key)
        with self.assertRaises(PermissionError):
            delete_user_template(self.alice.id, bob_obj.object_key)
        with self.assertRaises(PermissionError):
            validate_user_template_key(self.bob.id, alice_obj.object_key)

        # Path traversal or malformed keys are rejected
        for bad_key in (
            f"templates/users/{self.alice.id}/../{self.bob.id}/abc.md.j2",
            "avatars/1/evil.md.j2",
            "",
        ):
            with self.assertRaises(InvalidReportTemplate):
                validate_user_template_key(self.alice.id, bad_key)

        # Integrity verification detects tampered SHA-256
        with self.assertRaises(InvalidReportTemplate):
            load_user_template(self.alice.id, alice_obj.object_key, expected_sha256="0" * 64)

        # Deleting Alice's template via API never touches Bob's template
        UserReportTemplate.objects.create(
            user=self.alice,
            name="a.md.j2",
            object_key=alice_obj.object_key,
            sha256=alice_obj.sha256,
            size_bytes=alice_obj.size_bytes,
            is_active=True,
        )
        UserReportTemplate.objects.create(
            user=self.bob,
            name="b.md.j2",
            object_key=bob_obj.object_key,
            sha256=bob_obj.sha256,
            size_bytes=bob_obj.size_bytes,
            is_active=True,
        )
        self._client_for(self.alice).delete("/api/profile/report-template/")
        self.assertEqual(load_user_template(self.bob.id, bob_obj.object_key), "# Bob Private Template\n")

    def test_works_identically_for_userprofile_and_cisoprofile(self):
        for usr, marker in ((self.alice, "USERPROFILE_OK"), (self.ciso_user, "CISOPROFILE_OK")):
            client = self._client_for(usr)
            put_r = client.put(
                "/api/profile/report-template/",
                {"content": f"{marker}: {{{{ report.case_id }}}}\n"},
                format="json",
            )
            self.assertEqual(put_r.status_code, 200)

            case = Case.objects.create(
                description="Profile check", reporter=usr, status="Done", results="Safe"
            )
            dl = client.get(f"/api/cases/{case.id}/report.md")
            self.assertEqual(dl.status_code, 200)
            self.assertEqual(dl["X-Report-Template-Source"], "user_custom")
            self.assertIn(f"{marker}: {case.id}", dl.content.decode("utf-8"))

    def test_preview_endpoint_and_rbac_isolation_of_internal_comments_and_ai_data(self):
        ConnectorState.objects.update_or_create(name="ai_model", defaults={"enabled": True})
        mail = Mail.objects.create(
            subject="Payroll Update",
            reportedBy="alice@corp.test",
            to="alice@corp.test",
            mail_id="<m-rbac@corp.test>",
            date=timezone.now(),
        )
        alice_case = Case.objects.create(
            description="Alice reported phishing",
            reporter=self.alice,
            status="Done",
            results="Dangerous",
            final_confidence=89.0,
            verdict_explanation={"band": "dangerous", "decisive_rule": "tier-1 secret rule"},
        )
        alice_case.fileOrMail = CaseHasFileOrMail.objects.create(case=alice_case, mail=mail)
        alice_case.save(update_fields=["fileOrMail"])

        AiAssessment.objects.create(
            case=alice_case,
            model_version="v3",
            result="DANGEROUS",
            sub_class="phishing",
            score=9.0,
            confidence=90.0,
            tier="high",
            probabilities={"DANGEROUS": 0.9, "SAFE": 0.1},
        )
        CaseComment.objects.create(
            case=alice_case, author=self.alice, body="VISIBLE_PUBLIC_COMMENT", is_internal=False
        )
        CaseComment.objects.create(
            case=alice_case, author=self.cert_user, body="SECRET_ANALYST_INTERNAL_NOTE", is_internal=True
        )

        bob_case = Case.objects.create(
            description="Bob private case", reporter=self.bob, status="Done", results="Safe"
        )

        exfiltration_probe_tpl = (
            "CASE={{ report.case_id }}\n"
            "COMMENTS={% for c in comments %}[{{ c.body }}]{% endfor %}\n"
            "CROSS_CHECK={{ report.ai.cross_check.facts[0].text | default_dash }}\n"
        )

        alice_client = self._client_for(self.alice)
        cert_client = self._client_for(self.cert_user)

        # 1. Synthetic preview without case_id neither persists template nor touches DB cases
        syn = alice_client.post(
            "/api/profile/report-template/preview/",
            {"content": "PREVIEW={{ report.band }}"},
            format="json",
        )
        self.assertEqual(syn.status_code, 200)
        self.assertIn("PREVIEW=Dangerous", syn.json()["markdown"])
        self.assertFalse(UserReportTemplate.objects.filter(user=self.alice).exists())

        # 2. Alice cannot preview against Bob's case_id (404 enforced by submission_queryset)
        denied = alice_client.post(
            "/api/profile/report-template/preview/",
            {"content": exfiltration_probe_tpl, "case_id": bob_case.id},
            format="json",
        )
        self.assertEqual(denied.status_code, 404)

        # 3. Non-elevated reporter (Alice) rendering her own case NEVER receives internal comments or cross_check
        alice_prev = alice_client.post(
            "/api/profile/report-template/preview/",
            {"content": exfiltration_probe_tpl, "case_id": alice_case.id},
            format="json",
        )
        self.assertEqual(alice_prev.status_code, 200)
        alice_md = alice_prev.json()["markdown"]
        self.assertIn("VISIBLE_PUBLIC_COMMENT", alice_md)
        self.assertNotIn("SECRET_ANALYST_INTERNAL_NOTE", alice_md)
        self.assertNotIn("tier-1 secret rule", alice_md)
        self.assertIn("CROSS_CHECK=—", alice_md)

        # Same RBAC guarantee on GET /api/cases/<id>/report.md with saved personal template
        alice_client.put(
            "/api/profile/report-template/",
            {"content": exfiltration_probe_tpl},
            format="json",
        )
        dl_alice = alice_client.get(f"/api/cases/{alice_case.id}/report.md").content.decode("utf-8")
        self.assertIn("VISIBLE_PUBLIC_COMMENT", dl_alice)
        self.assertNotIn("SECRET_ANALYST_INTERNAL_NOTE", dl_alice)
        self.assertNotIn("tier-1 secret rule", dl_alice)

        # 4. Elevated CERT analyst rendering the exact same template on Alice's case DOES see internal notes & cross_check
        cert_prev = cert_client.post(
            "/api/profile/report-template/preview/",
            {"content": exfiltration_probe_tpl, "case_id": alice_case.id},
            format="json",
        )
        self.assertEqual(cert_prev.status_code, 200)
        cert_md = cert_prev.json()["markdown"]
        self.assertIn("VISIBLE_PUBLIC_COMMENT", cert_md)
        self.assertIn("SECRET_ANALYST_INTERNAL_NOTE", cert_md)
        self.assertIn("tier-1 secret rule", cert_md)

    def test_preview_renders_synthetic_urlscan_vt_and_enforces_rbac_on_real_analyzer_reports(self):
        alice_client = self._client_for(self.alice)
        cert_client = self._client_for(self.cert_user)

        cortex_tpl = (
            "{% for rep in analyzer_reports %}"
            "ANALYZER={{ rep.analyzer_name }}|FULL_PRESENT={{ rep.full is mapping }}\n"
            "{% set reqs = (rep.full | dig('data', 'requests')) or [] %}"
            "{% for entry in reqs %}"
            "URLSCAN_REF={{ (entry | dig('request', 'request', 'headers')) | header_get('referer') | defang }}\n"
            "{% endfor %}"
            "{% set jarm = rep.full | dig('results', 'data', 'attributes', 'jarm') %}"
            "{% if jarm %}VT_JARM={{ jarm }}\n{% endif %}"
            "{% set soc_internal = rep.full | dig('internal_soc_url') %}"
            "{% if soc_internal %}SOC_SECRET={{ soc_internal }}\n{% endif %}"
            "{% endfor %}"
        )

        # 1. Synthetic preview (no case_id) lets any authenticated user test UrlScan & VT expressions
        syn_resp = alice_client.post(
            "/api/profile/report-template/preview/",
            {"content": cortex_tpl},
            format="json",
        )
        self.assertEqual(syn_resp.status_code, 200)
        syn_md = syn_resp.json()["markdown"]
        self.assertIn("ANALYZER=Urlscan_io_Scan|FULL_PRESENT=True", syn_md)
        self.assertIn("URLSCAN_REF=hxxps[:]//portal-redirect[.]example[.]test/lure", syn_md)
        self.assertIn(
            "VT_JARM=27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d",
            syn_md,
        )

        # 2. Real case_id: non-elevated reporter (Alice) NEVER sees `rep.full` (internal SOC data stays hidden),
        #    whereas elevated CERT analyst (Dana) sees `rep.full` and extracts UrlScan Referer + SOC metadata.
        url_obj = URL.objects.create(address="https://phish-portal.bad.test/sso")
        real_case = Case.objects.create(
            description="Alice URL submission",
            reporter=self.alice,
            status="Done",
            results="Dangerous",
            final_confidence=91.0,
        )
        real_case.nonFileIocs = CaseHasNonFileIocs.objects.create(case=real_case, url=url_obj)
        real_case.save(update_fields=["nonFileIocs"])

        urlscan_az = Analyzer.objects.create(
            name="Urlscan_io_Scan", analyzer_cortex_id="us-rbac-1", tier=1
        )
        AnalyzerReport.objects.create(
            cortex_job_id="job-rbac-us-1",
            type="url",
            status="Success",
            analyzer=urlscan_az,
            url=url_obj,
            level="malicious",
            confidence=93,
            score=9.5,
            report_summary={"verdict": "malicious"},
            report_taxonomy={"level": "malicious"},
            report_full={
                "internal_soc_url": "https://lookyloo.soc.internal/tree/secret-uuid",
                "data": {
                    "requests": [
                        {
                            "request": {
                                "request": {
                                    "url": "https://phish-portal.bad.test/sso",
                                    "headers": {
                                        "referer": "https://redirector.bad.test/entry",
                                    },
                                }
                            }
                        }
                    ]
                },
            },
        )

        alice_real = alice_client.post(
            "/api/profile/report-template/preview/",
            {"content": cortex_tpl, "case_id": real_case.id},
            format="json",
        )
        self.assertEqual(alice_real.status_code, 200)
        alice_real_md = alice_real.json()["markdown"]
        self.assertIn("ANALYZER=Urlscan_io_Scan|FULL_PRESENT=False", alice_real_md)
        self.assertNotIn("redirector[.]bad[.]test", alice_real_md)
        self.assertNotIn("lookyloo.soc.internal", alice_real_md)

        alice_client.put(
            "/api/profile/report-template/",
            {"content": cortex_tpl},
            format="json",
        )
        alice_dl_md = alice_client.get(f"/api/cases/{real_case.id}/report.md").content.decode("utf-8")
        self.assertIn("ANALYZER=Urlscan_io_Scan|FULL_PRESENT=False", alice_dl_md)
        self.assertNotIn("lookyloo.soc.internal", alice_dl_md)

        cert_real = cert_client.post(
            "/api/profile/report-template/preview/",
            {"content": cortex_tpl, "case_id": real_case.id},
            format="json",
        )
        self.assertEqual(cert_real.status_code, 200)
        cert_real_md = cert_real.json()["markdown"]
        self.assertIn("ANALYZER=Urlscan_io_Scan|FULL_PRESENT=True", cert_real_md)
        self.assertIn("URLSCAN_REF=hxxps[:]//redirector[.]bad[.]test/entry", cert_real_md)
        self.assertIn("SOC_SECRET=https://lookyloo.soc.internal/tree/secret-uuid", cert_real_md)
