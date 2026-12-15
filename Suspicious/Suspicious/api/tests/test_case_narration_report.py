"""Case.narration in the HTML and Markdown case reports and in the markdown_report state digest."""
from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from case_handler.models import Case, ObservableGroup, ObservableGroupArtifact
from ip_process.models import IP

_HOSTILE = "<script>alert(1)</script> [click](https://bad.example/x)\n# Heading"


@override_settings(ROOT_URLCONF="suspicious.urls")
class CaseNarrationReportTest(TestCase):
    def setUp(self):
        user = User.objects.create_user(username="analyst", password="pw-12345")
        user.groups.add(Group.objects.get_or_create(name="CERT")[0])
        self.client = APIClient()
        self.client.force_authenticate(user)
        group = ObservableGroup.objects.create()
        ObservableGroupArtifact.objects.create(group=group, artifact_type="IP", ip=IP.objects.create(address="192.0.2.9"))
        self.case = Case.objects.create(
            description="Reported text", reporter=user, observable_group=group,
            results="Dangerous", final_score=9.0, final_confidence=80.0,
            narration={"text": _HOSTILE, "provider": "ollama", "model": "example-model",
                       "generated_at": "2026-12-01T10:00:00+00:00", "verdict": ["Dangerous", 9.0, 80]},
        )

    def _html(self):
        return self.client.get(f"/api/cases/{self.case.id}/report/?format=html").content.decode()

    def _md(self):
        return self.client.get(f"/api/cases/{self.case.id}/report.md").content.decode()

    def test_html_shows_a_labelled_escaped_summary_after_the_description(self):
        body = self._html()
        self.assertIn("AI summary", body)
        self.assertIn("AI-written summary, checked against the verdict, not reviewed by an analyst", body)
        self.assertIn("example-model", body)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
        self.assertLess(body.index("Reported text"), body.index("AI summary"))

    def test_markdown_shows_a_labelled_escaped_summary(self):
        body = self._md()
        self.assertIn("## AI summary", body)
        self.assertIn("AI-written summary, checked against the verdict, not reviewed by an analyst", body)
        self.assertIn("example-model", body)
        self.assertNotIn("<script>", body)
        self.assertNotIn("[click](", body)
        self.assertNotIn("# Heading", body.splitlines())
        self.assertLess(body.index("Reported text"), body.index("## AI summary"))

    def test_no_section_without_a_current_narration(self):
        for narration in (None, {**self.case.narration, "verdict": ["Safe", 0.0, 0]}):
            Case.objects.filter(pk=self.case.pk).update(narration=narration)
            with self.subTest(narration=bool(narration)):
                self.assertNotIn("AI summary", self._html())
                self.assertNotIn("AI summary", self._md())

    def test_a_blank_model_reads_unknown(self):
        Case.objects.filter(pk=self.case.pk).update(narration={**self.case.narration, "model": ""})
        self.assertIn("model unknown", self._html())
        self.assertIn("model unknown", self._md())

    def test_state_digest_changes_with_the_narration(self):
        from api.utils.case_report_jinja import load_builtin_default_template
        from api.utils.case_report_model import build_case_report
        from connectors.contrib.markdown_report import service

        def digest():
            case = Case.objects.get(pk=self.case.pk)
            return service.compute_case_state_digest(
                case, build_case_report(case, None, elevated=True),
                resolved_template=load_builtin_default_template(), elevated=True,
            )

        before = digest()
        Case.objects.filter(pk=self.case.pk).update(narration={**self.case.narration, "text": "Other words."})
        self.assertNotEqual(before, digest())
